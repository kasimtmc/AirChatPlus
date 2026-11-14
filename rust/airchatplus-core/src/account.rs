//! An account at a server (protocol §13): register, sign in and sign out, one request at a time over
//! a [`Transport`] the platform provides.
//!
//! The password is used here and nowhere else: what leaves the device is `auth_key`, bound to the
//! server and the name (§13.2).

use airchat_protocol::{
    account::{
        self, AUTH_KEY_LEN, AccountError, Action, Answer, Authorized, Failure, Params, Register, Rekey, Request,
        SALT_LEN, SignIn, TOKEN_LEN,
    },
    crypto::{CryptoError, SecretBytes, random},
    identity::Identity,
};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// The shortest password, in characters (§13.2).
pub const MIN_PASSWORD_CHARS: usize = 10;

/// Carries one request to the server's account endpoint (an HTTPS `POST`) and returns the body of
/// its answer.
pub trait Transport {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable>;
}

/// The server could not be reached, or did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreachable;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    #[error("not a valid name")]
    InvalidName,
    #[error("not a valid server name")]
    InvalidServer,
    #[error("the password has fewer than {MIN_PASSWORD_CHARS} characters")]
    PasswordTooShort,
    #[error("the name is taken")]
    NameTaken,
    #[error("wrong name or password")]
    WrongCredentials,
    #[error("too many attempts; try again in {retry_after} s")]
    TooManyAttempts { retry_after: u32 },
    #[error("the session is no longer valid")]
    SessionRefused,
    #[error("the server could not be reached")]
    Unreachable,
    #[error("the server and this device do not understand each other")]
    Protocol,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl From<AccountError> for ClientError {
    fn from(error: AccountError) -> Self {
        match error {
            AccountError::InvalidName => Self::InvalidName,
            AccountError::InvalidServer => Self::InvalidServer,
            AccountError::Malformed | AccountError::Params => Self::Protocol,
            AccountError::Crypto(error) => Self::Crypto(error),
        }
    }
}

/// What a device keeps of a signed-in account; the platform stores it encrypted.
#[derive(Debug)]
pub struct Session {
    pub server: String,
    pub name: String,
    pub identity: Identity,
    pub token: SecretBytes<TOKEN_LEN>,
}

#[derive(Debug)]
pub struct SignedIn {
    pub session: Session,
    /// The account had another key, which this sign in replaced, signing out any other device (A-5).
    pub replaced: bool,
}

/// The name as the server knows it: what the user typed, trimmed and lowercased (§13.1).
pub fn normalize_name(typed: &str) -> Result<String, ClientError> {
    let name = typed.trim().to_lowercase();
    account::check_name(&name)?;
    Ok(name)
}

/// Creates the account `name@server` with a new identity, and signs in.
pub fn register(
    transport: &dyn Transport,
    server: &str,
    typed_name: &str,
    password: &str,
) -> Result<Session, ClientError> {
    account::check_server(server)?;
    let name = normalize_name(typed_name)?;
    let password = nfc(password);
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ClientError::PasswordTooShort);
    }
    // For a name with no account the answer carries the server's current parameters (§13.3); for a
    // taken name the register below fails anyway.
    let Answer::Parameters { params, .. } = exchange(transport, &Request::Prelogin { name: name.clone() })? else {
        return Err(ClientError::Protocol);
    };
    let salt = random::array::<SALT_LEN>()?;
    let auth_key = derive(&password, &salt, params, server, &name)?;
    let identity = Identity::generate()?;
    let request = Register::new(&identity, server, &name, Rekey { salt, params, auth_key })?;
    match exchange(transport, &Request::Register(request))? {
        Answer::Session { token, replaced: false } => Ok(Session {
            server: server.to_owned(),
            name,
            identity,
            token,
        }),
        _ => Err(ClientError::Protocol),
    }
}

/// Signs in to `name@server` with a new identity: keys are never backed up, so the one this device
/// may have had is gone with its session, and the account's contacts see the key change (A-5).
///
/// It never re-keys (§13.5): a device cannot tell the server's current parameters from the
/// account's, and accounts registered at a server carry its parameters anyway.
pub fn sign_in(
    transport: &dyn Transport,
    server: &str,
    typed_name: &str,
    password: &str,
) -> Result<SignedIn, ClientError> {
    account::check_server(server)?;
    let name = normalize_name(typed_name)?;
    let password = nfc(password);
    let Answer::Parameters { salt, params } = exchange(transport, &Request::Prelogin { name: name.clone() })? else {
        return Err(ClientError::Protocol);
    };
    let auth_key = derive(&password, &salt, params, server, &name)?;
    let identity = Identity::generate()?;
    // Asked for after the slow derivation, so it is fresh when used.
    let Answer::Challenge { nonce } = exchange(transport, &Request::ChallengeRequest)? else {
        return Err(ClientError::Protocol);
    };
    let request = SignIn::new(&identity, server, &name, auth_key, nonce, None)?;
    match exchange(transport, &Request::SignIn(request))? {
        Answer::Session { token, replaced } => Ok(SignedIn {
            session: Session {
                server: server.to_owned(),
                name,
                identity,
                token,
            },
            replaced,
        }),
        _ => Err(ClientError::Protocol),
    }
}

impl Session {
    /// Ends this session at the server.
    pub fn sign_out(&self, transport: &dyn Transport) -> Result<(), ClientError> {
        let Answer::Challenge { nonce } = exchange(transport, &Request::ChallengeRequest)? else {
            return Err(ClientError::Protocol);
        };
        let request = Authorized::new(&self.identity, &self.server, self.token.clone(), nonce, Action::SignOut)?;
        match exchange(transport, &Request::Authorized(request))? {
            Answer::Done => Ok(()),
            _ => Err(ClientError::Protocol),
        }
    }
}

/// The password in Unicode NFC (§13.2), in a buffer wiped when dropped. Sized up front so that it
/// never reallocates and leaves copies behind (NFC grows a string at most threefold).
fn nfc(password: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
    normalized.extend(password.nfc());
    normalized
}

fn derive(
    password: &str,
    salt: &[u8; SALT_LEN],
    params: Params,
    server: &str,
    name: &str,
) -> Result<SecretBytes<AUTH_KEY_LEN>, ClientError> {
    // A server may not make the device spend more than §13.2 allows.
    if !params.accepted() {
        return Err(ClientError::Protocol);
    }
    Ok(account::auth_key(password.as_bytes(), salt, params, server, name)?)
}

/// Sends one request and returns the answer, or the server's refusal as an error.
fn exchange(transport: &dyn Transport, request: &Request) -> Result<Answer, ClientError> {
    // Requests may carry an auth key or a token: wipe the bytes once sent.
    let bytes = Zeroizing::new(request.encode());
    let answer = Zeroizing::new(
        transport
            .exchange(&bytes)
            .map_err(|Unreachable| ClientError::Unreachable)?,
    );
    match Answer::decode(&answer)? {
        Answer::Failure { failure, retry_after } => Err(match failure {
            Failure::NameTaken => ClientError::NameTaken,
            Failure::WrongCredentials => ClientError::WrongCredentials,
            Failure::TooManyAttempts => ClientError::TooManyAttempts { retry_after },
            Failure::InvalidName => ClientError::InvalidName,
            Failure::SessionRefused => ClientError::SessionRefused,
            // Refused (§14) answers mail requests only, which this module does not make.
            Failure::Malformed | Failure::ChallengeExpired | Failure::ParamsRefused | Failure::Refused => {
                ClientError::Protocol
            }
        }),
        answer => Ok(answer),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        net::{IpAddr, Ipv4Addr},
        time::Instant,
    };

    use airchat_protocol::crypto::pin::{self, PinParams};
    use airchatplus_server::{service::Service, store::Store};

    use super::*;

    const SERVER: &str = "chat.example.org";
    const PASSWORD: &str = "correct horse battery staple";

    /// The real server, in process, recording every request it gets.
    struct Server {
        service: RefCell<Service>,
        sent: RefCell<Vec<Vec<u8>>>,
        source: Cell<u8>,
    }

    impl Server {
        fn new() -> Self {
            Self {
                service: RefCell::new(Service::new(SERVER.into(), Store::in_memory().unwrap()).unwrap()),
                sent: RefCell::new(Vec::new()),
                source: Cell::new(1),
            }
        }
    }

    impl Transport for Server {
        fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
            self.sent.borrow_mut().push(request.to_vec());
            let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, self.source.get()));
            Ok(self
                .service
                .borrow_mut()
                .handle(request, source, Instant::now(), 20_000))
        }
    }

    struct Down;

    impl Transport for Down {
        fn exchange(&self, _: &[u8]) -> Result<Vec<u8>, Unreachable> {
            Err(Unreachable)
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    /// Stage 1 gate: the password never leaves the device — neither as typed, nor in any common
    /// encoding, nor the Argon2id root derived from it (§13.2).
    #[test]
    fn the_password_never_leaves_the_device() {
        let server = Server::new();
        let typed = "Şifre: café über alles";
        let session = register(&server, SERVER, "Ayla", typed).unwrap();
        session.sign_out(&server).unwrap();
        let signed_in = sign_in(&server, SERVER, "ayla", typed).unwrap();
        signed_in.session.sign_out(&server).unwrap();
        assert_eq!(
            sign_in(&server, SERVER, "ayla", "wrong password!").unwrap_err(),
            ClientError::WrongCredentials
        );

        let utf16 = |text: &str, big_endian: bool| -> Vec<u8> {
            text.encode_utf16()
                .flat_map(|unit| {
                    if big_endian {
                        unit.to_be_bytes()
                    } else {
                        unit.to_le_bytes()
                    }
                })
                .collect()
        };
        let nfc_form: String = typed.nfc().collect();
        let nfd_form: String = typed.nfd().collect();
        let Answer::Parameters { salt, params } = Answer::decode(&server.service.borrow_mut().handle(
            &Request::Prelogin { name: "ayla".into() }.encode(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
            Instant::now(),
            20_000,
        ))
        .unwrap() else {
            panic!("no parameters")
        };
        let root = pin::derive_key(
            nfc_form.as_bytes(),
            &salt,
            PinParams {
                memory_kib: params.memory_kib,
                iterations: params.iterations,
                parallelism: u32::from(params.parallelism),
            },
        )
        .unwrap();
        let forbidden = [
            nfc_form.as_bytes().to_vec(),
            nfd_form.as_bytes().to_vec(),
            utf16(&nfc_form, true),
            utf16(&nfc_form, false),
            nfc_form.to_lowercase().into_bytes(),
            root.expose().to_vec(),
            // Any eight characters in a row would be a leak too.
            nfc_form.as_bytes()[..8].to_vec(),
        ];
        let sent = server.sent.borrow();
        assert_eq!(sent.len(), 12);
        for request in sent.iter() {
            for secret in &forbidden {
                assert!(!contains(request, secret), "a request carries the password");
            }
        }
    }

    #[test]
    fn a_new_sign_in_replaces_the_key_and_ends_the_old_session() {
        let server = Server::new();
        let first = register(&server, SERVER, "ayla", PASSWORD).unwrap();
        let second = sign_in(&server, SERVER, " AYLA ", PASSWORD).unwrap();
        assert!(second.replaced);
        assert_eq!(second.session.name, "ayla");
        assert_ne!(first.identity.public(), second.session.identity.public());
        assert_eq!(first.sign_out(&server).unwrap_err(), ClientError::SessionRefused);
        second.session.sign_out(&server).unwrap();
        // A session ends once.
        assert_eq!(
            second.session.sign_out(&server).unwrap_err(),
            ClientError::SessionRefused
        );
    }

    #[test]
    fn refusals_reach_the_caller() {
        let server = Server::new();
        register(&server, SERVER, "ayla", PASSWORD).unwrap();
        assert_eq!(
            register(&server, SERVER, "Ayla", PASSWORD).unwrap_err(),
            ClientError::NameTaken
        );
        // An unknown name and a wrong password look alike.
        assert_eq!(
            sign_in(&server, SERVER, "berk", PASSWORD).unwrap_err(),
            ClientError::WrongCredentials
        );
        assert_eq!(
            sign_in(&server, SERVER, "ayla", "not the password").unwrap_err(),
            ClientError::WrongCredentials
        );
        // What is signed for another server is refused, the right password notwithstanding.
        assert_eq!(
            sign_in(&server, "other.example.org", "ayla", PASSWORD).unwrap_err(),
            ClientError::Protocol
        );
    }

    #[test]
    fn limits_hold_against_guessing() {
        let server = Server::new();
        register(&server, SERVER, "ayla", PASSWORD).unwrap();
        let mut refused = None;
        for attempt in 0..20u8 {
            server.source.set(10 + attempt);
            match sign_in(&server, SERVER, "ayla", "a wrong password") {
                Err(ClientError::WrongCredentials) => {}
                Err(ClientError::TooManyAttempts { retry_after }) => {
                    refused = Some(retry_after);
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(
            refused.is_some_and(|seconds| seconds > 0),
            "guessing from many sources was never slowed"
        );
    }

    #[test]
    fn bad_input_is_refused_before_anything_is_sent() {
        let server = Server::new();
        assert_eq!(
            register(&server, SERVER, "ayla", "short").unwrap_err(),
            ClientError::PasswordTooShort
        );
        assert_eq!(
            register(&server, SERVER, "a", PASSWORD).unwrap_err(),
            ClientError::InvalidName
        );
        assert_eq!(
            register(&server, SERVER, "ay la", PASSWORD).unwrap_err(),
            ClientError::InvalidName
        );
        assert_eq!(
            sign_in(&server, "Chat.Example.org", "ayla", PASSWORD).unwrap_err(),
            ClientError::InvalidServer
        );
        assert!(server.sent.borrow().is_empty());
        assert_eq!(
            register(&Down, SERVER, "ayla", PASSWORD).unwrap_err(),
            ClientError::Unreachable
        );
    }

    #[test]
    fn names_are_normalized() {
        assert_eq!(normalize_name("  Ayla.K_7 ").unwrap(), "ayla.k_7");
        assert_eq!(normalize_name("İpek").unwrap_err(), ClientError::InvalidName);
    }
}
