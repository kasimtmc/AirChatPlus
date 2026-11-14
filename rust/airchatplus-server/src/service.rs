//! The account service (protocol §13): one request's bytes in, one answer's bytes out. No I/O but
//! the store; time is given, so tests can move it.

use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use airchat_protocol::{
    account::{
        AUTH_KEY_LEN, Action, Answer, Authorized, Failure, NONCE_LEN, Params, Register, Rekey, Request, SALT_LEN,
        SignIn, fake_salt,
    },
    crypto::{
        SecretBytes,
        hash::{equal_in_constant_time, sha256},
        pin::{self, PinParams},
        random,
    },
};

use crate::{
    limits::Limits,
    store::{Account, Store, VERIFIER_LEN},
};

/// The parameters this server gives devices for new passwords: the least §13.2 allows.
pub const CURRENT_PARAMS: Params = Params::MIN;

/// Argon2id parameters of the server's own slow hash of auth keys (§13.2). Lighter than the
/// device's, as the server pays it for every sign in; a guesser pays both.
const VERIFIER_PARAMS: PinParams = PinParams {
    memory_kib: 19 * 1024,
    iterations: 2,
    parallelism: 1,
};

const CHALLENGE_LIFETIME: Duration = Duration::from_secs(60);
/// Challenges outstanding at once; beyond it the oldest go first.
const MAX_CHALLENGES: usize = 100_000;
/// How long a deleted account's name stays taken (§13.4).
const QUARANTINE_DAYS: i64 = 30;

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error("not a valid server name")]
    InvalidServer,
    #[error(transparent)]
    Store(#[from] rusqlite::Error),
    #[error(transparent)]
    Crypto(#[from] airchat_protocol::crypto::CryptoError),
}

pub struct Service {
    server: String,
    store: Store,
    secret: [u8; 32],
    challenges: HashMap<[u8; NONCE_LEN], Instant>,
    limits: Limits,
}

type Outcome = Result<Answer, ServiceError>;

fn refuse(failure: Failure) -> Outcome {
    Ok(Answer::Failure {
        failure,
        retry_after: 0,
    })
}

fn wait(seconds: u32) -> Outcome {
    Ok(Answer::Failure {
        failure: Failure::TooManyAttempts,
        retry_after: seconds,
    })
}

impl Service {
    pub fn new(server: String, store: Store) -> Result<Self, ServiceError> {
        airchat_protocol::account::check_server(&server).map_err(|_| ServiceError::InvalidServer)?;
        let mut made = None;
        let secret = store.secret(|| {
            let secret = random::array::<32>();
            made = Some(secret.is_ok());
            secret.unwrap_or([0; 32])
        })?;
        if made == Some(false) {
            return Err(airchat_protocol::crypto::CryptoError::Random.into());
        }
        Ok(Self {
            server,
            store,
            secret,
            challenges: HashMap::new(),
            limits: Limits::default(),
        })
    }

    /// Answers one request. `today` is the day number (days since 1970) records are kept at.
    pub fn handle(&mut self, body: &[u8], source: IpAddr, now: Instant, today: i64) -> Vec<u8> {
        let answer = match Request::decode(body) {
            Ok(request) => self.answer(request, source, now, today),
            Err(_) => refuse(Failure::Malformed),
        };
        // An internal failure is reported as a refusal; nothing about it reaches the device.
        answer
            .unwrap_or(Answer::Failure {
                failure: Failure::Malformed,
                retry_after: 0,
            })
            .encode()
    }

    fn answer(&mut self, request: Request, source: IpAddr, now: Instant, today: i64) -> Outcome {
        match request {
            Request::Prelogin { name } => {
                if let Some(seconds) = self.limits.ask(source, now) {
                    return wait(seconds);
                }
                Ok(match self.store.account(&name)? {
                    Some(account) => Answer::Parameters {
                        salt: account.salt,
                        params: account.params,
                    },
                    None => Answer::Parameters {
                        salt: fake_salt(&self.secret, &name),
                        params: CURRENT_PARAMS,
                    },
                })
            }
            Request::ChallengeRequest => {
                if let Some(seconds) = self.limits.ask(source, now) {
                    return wait(seconds);
                }
                Ok(Answer::Challenge {
                    nonce: self.new_challenge(now)?,
                })
            }
            Request::Register(register) => self.register(register, source, now, today),
            Request::SignIn(sign_in) => self.sign_in(sign_in, source, now, today),
            Request::Authorized(authorized) => self.authorized(authorized, source, now, today),
        }
    }

    fn register(&mut self, register: Register, source: IpAddr, now: Instant, today: i64) -> Outcome {
        if let Some(seconds) = self.limits.register(source, now) {
            return wait(seconds);
        }
        if !register.password.params.accepted() {
            return refuse(Failure::ParamsRefused);
        }
        if !register.verify(&self.server) {
            return refuse(Failure::Malformed);
        }
        if self.store.name_taken(&register.name, today)? {
            return refuse(Failure::NameTaken);
        }
        let (verifier, verifier_salt) = new_verifier(&register.password.auth_key)?;
        self.store.insert_account(
            &Account {
                name: register.name.clone(),
                identity: register.identity,
                salt: register.password.salt,
                params: register.password.params,
                verifier,
                verifier_salt,
            },
            today,
        )?;
        let token = self.new_session(&register.name, &register.identity, today)?;
        Ok(Answer::Session { token, replaced: false })
    }

    fn sign_in(&mut self, sign_in: SignIn, source: IpAddr, now: Instant, today: i64) -> Outcome {
        if let Some(seconds) = self.limits.may_try(source, &sign_in.name, now) {
            return wait(seconds);
        }
        // Cheap checks first, so a bad request costs no slow hash.
        if !sign_in.verify(&self.server) {
            return refuse(Failure::Malformed);
        }
        if !self.take_challenge(&sign_in.nonce, now) {
            return refuse(Failure::ChallengeExpired);
        }
        if let Some(rekey) = &sign_in.rekey
            && !rekey.params.accepted()
        {
            return refuse(Failure::ParamsRefused);
        }
        let account = self.store.account(&sign_in.name)?;
        if !self.password_matches(account.as_ref(), &sign_in.auth_key)? {
            self.limits.failed(source, &sign_in.name, now);
            return refuse(Failure::WrongCredentials);
        }
        let account = account.expect("a matching password has an account");
        self.limits.succeeded(&account.name);
        if let Some(rekey) = &sign_in.rekey {
            self.set_password(&account.name, rekey)?;
        }
        let replaced = account.identity != sign_in.identity;
        if replaced {
            self.store.replace_identity(&account.name, &sign_in.identity)?;
        }
        let token = self.new_session(&account.name, &sign_in.identity, today)?;
        Ok(Answer::Session { token, replaced })
    }

    fn authorized(&mut self, authorized: Authorized, source: IpAddr, now: Instant, today: i64) -> Outcome {
        let token_hash = sha256(&[authorized.token.expose()]);
        let Some(session) = self.store.session(&token_hash)? else {
            return refuse(Failure::SessionRefused);
        };
        if !authorized.verify(&session.identity, &self.server) {
            return refuse(Failure::SessionRefused);
        }
        if !self.take_challenge(&authorized.nonce, now) {
            return refuse(Failure::ChallengeExpired);
        }
        self.store.touch_session(&token_hash, today)?;
        match &authorized.action {
            Action::SignOut => self.store.delete_session(&token_hash)?,
            Action::Delete { auth_key } | Action::ChangePassword { auth_key, .. } => {
                if let Some(seconds) = self.limits.may_try(source, &session.name, now) {
                    return wait(seconds);
                }
                if let Action::ChangePassword { new, .. } = &authorized.action
                    && !new.params.accepted()
                {
                    return refuse(Failure::ParamsRefused);
                }
                let account = self.store.account(&session.name)?;
                if !self.password_matches(account.as_ref(), auth_key)? {
                    self.limits.failed(source, &session.name, now);
                    return refuse(Failure::WrongCredentials);
                }
                self.limits.succeeded(&session.name);
                match &authorized.action {
                    Action::ChangePassword { new, .. } => {
                        self.set_password(&session.name, new)?;
                        self.store.delete_other_sessions(&session.name, &token_hash)?;
                    }
                    _ => self.store.delete_account(&session.name, today + QUARANTINE_DAYS)?,
                }
            }
        }
        Ok(Answer::Done)
    }

    /// Whether `auth_key` is the account's. Without an account the same slow hash is computed
    /// against a dummy, so the answer takes as long either way (§13.7).
    fn password_matches(
        &self,
        account: Option<&Account>,
        auth_key: &SecretBytes<AUTH_KEY_LEN>,
    ) -> Result<bool, ServiceError> {
        let (expected, salt) = match account {
            Some(account) => (account.verifier, account.verifier_salt),
            None => ([0; VERIFIER_LEN], [0; SALT_LEN]),
        };
        let actual = verifier(auth_key, &salt)?;
        Ok(account.is_some() && equal_in_constant_time(actual.expose(), &expected))
    }

    fn set_password(&self, name: &str, rekey: &Rekey) -> Result<(), ServiceError> {
        let (verifier, verifier_salt) = new_verifier(&rekey.auth_key)?;
        self.store
            .set_password(name, &rekey.salt, rekey.params, &verifier, &verifier_salt)?;
        Ok(())
    }

    fn new_session(
        &self,
        name: &str,
        identity: &airchat_protocol::identity::PublicIdentity,
        today: i64,
    ) -> Result<SecretBytes<32>, ServiceError> {
        let token = SecretBytes::<32>::random()?;
        self.store
            .insert_session(&sha256(&[token.expose()]), name, identity, today)?;
        Ok(token)
    }

    fn new_challenge(&mut self, now: Instant) -> Result<[u8; NONCE_LEN], ServiceError> {
        self.challenges
            .retain(|_, issued| now.duration_since(*issued) < CHALLENGE_LIFETIME);
        if self.challenges.len() >= MAX_CHALLENGES
            && let Some(oldest) = self
                .challenges
                .iter()
                .min_by_key(|(_, issued)| **issued)
                .map(|(n, _)| *n)
        {
            self.challenges.remove(&oldest);
        }
        let nonce = random::array::<NONCE_LEN>()?;
        self.challenges.insert(nonce, now);
        Ok(nonce)
    }

    /// Uses up a challenge: true if it was issued here less than a minute ago and not used before.
    fn take_challenge(&mut self, nonce: &[u8; NONCE_LEN], now: Instant) -> bool {
        self.challenges
            .remove(nonce)
            .is_some_and(|issued| now.duration_since(issued) < CHALLENGE_LIFETIME)
    }
}

fn verifier(auth_key: &SecretBytes<AUTH_KEY_LEN>, salt: &[u8; SALT_LEN]) -> Result<SecretBytes<32>, ServiceError> {
    Ok(pin::derive_key(auth_key.expose(), salt, VERIFIER_PARAMS)?)
}

fn new_verifier(auth_key: &SecretBytes<AUTH_KEY_LEN>) -> Result<([u8; VERIFIER_LEN], [u8; SALT_LEN]), ServiceError> {
    let salt = random::array::<SALT_LEN>()?;
    Ok((*verifier(auth_key, &salt)?.expose(), salt))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use airchat_protocol::identity::Identity;

    use super::*;

    const SERVER: &str = "chat.example.org";
    const TODAY: i64 = 20_000;

    struct Net {
        service: Service,
        now: Instant,
        source: IpAddr,
    }

    fn key(byte: u8) -> SecretBytes<32> {
        SecretBytes::from_slice(&[byte; 32]).unwrap()
    }

    fn password(byte: u8) -> Rekey {
        Rekey {
            salt: [byte; SALT_LEN],
            params: Params::MIN,
            auth_key: key(byte),
        }
    }

    impl Net {
        fn new() -> Self {
            Self {
                service: Service::new(SERVER.into(), Store::in_memory().unwrap()).unwrap(),
                now: Instant::now(),
                source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            }
        }

        fn send(&mut self, request: Request) -> Answer {
            let bytes = self.service.handle(&request.encode(), self.source, self.now, TODAY);
            Answer::decode(&bytes).unwrap()
        }

        fn challenge(&mut self) -> [u8; 32] {
            match self.send(Request::ChallengeRequest) {
                Answer::Challenge { nonce } => nonce,
                other => panic!("{other:?}"),
            }
        }

        fn register(&mut self, me: &Identity, name: &str, byte: u8) -> Answer {
            self.send(Request::Register(
                Register::new(me, SERVER, name, password(byte)).unwrap(),
            ))
        }

        fn sign_in(&mut self, me: &Identity, name: &str, byte: u8) -> Answer {
            let nonce = self.challenge();
            self.send(Request::SignIn(
                SignIn::new(me, SERVER, name, key(byte), nonce, None).unwrap(),
            ))
        }

        fn act(&mut self, me: &Identity, token: &SecretBytes<32>, action: Action) -> Answer {
            let nonce = self.challenge();
            self.send(Request::Authorized(
                Authorized::new(me, SERVER, token.clone(), nonce, action).unwrap(),
            ))
        }
    }

    fn token(answer: Answer) -> SecretBytes<32> {
        match answer {
            Answer::Session { token, .. } => token,
            other => panic!("{other:?}"),
        }
    }

    fn failure(answer: Answer) -> Failure {
        match answer {
            Answer::Failure { failure, .. } => failure,
            other => panic!("{other:?}"),
        }
    }

    fn identity(byte: u8) -> Identity {
        Identity::from_seed(SecretBytes::from_slice(&[byte; 32]).unwrap())
    }

    #[test]
    fn register_sign_in_and_sign_out() {
        let mut net = Net::new();
        let me = identity(1);
        let first = token(net.register(&me, "kasim", 1));
        assert_eq!(failure(net.register(&identity(2), "kasim", 2)), Failure::NameTaken);
        let second = match net.sign_in(&me, "kasim", 1) {
            Answer::Session { token, replaced } => {
                assert!(!replaced, "the same device");
                token
            }
            other => panic!("{other:?}"),
        };
        assert!(matches!(net.act(&me, &second, Action::SignOut), Answer::Done));
        assert_eq!(failure(net.act(&me, &second, Action::SignOut)), Failure::SessionRefused);
        assert!(
            matches!(net.act(&me, &first, Action::SignOut), Answer::Done),
            "the other session stays"
        );
    }

    #[test]
    fn prelogin_and_sign_in_do_not_tell_whether_an_account_exists() {
        let mut net = Net::new();
        net.register(&identity(1), "kasim", 1);
        let ask = |net: &mut Net, name: &str| match net.send(Request::Prelogin { name: name.into() }) {
            Answer::Parameters { salt, params } => (salt, params),
            other => panic!("{other:?}"),
        };
        let real = ask(&mut net, "kasim");
        assert_eq!(real, ([1; SALT_LEN], Params::MIN));
        let fake = ask(&mut net, "nobody");
        assert_eq!(fake, ask(&mut net, "nobody"), "the same every time");
        assert_eq!(fake.1, real.1, "the same parameters");
        assert_ne!(fake.0, ask(&mut net, "nobody2").0, "a salt per name");
        // A wrong password and an unknown name fail alike.
        assert_eq!(
            failure(net.sign_in(&identity(1), "kasim", 9)),
            Failure::WrongCredentials
        );
        assert_eq!(
            failure(net.sign_in(&identity(1), "nobody", 9)),
            Failure::WrongCredentials
        );
    }

    #[test]
    fn failed_sign_ins_are_limited_per_name() {
        let mut net = Net::new();
        net.register(&identity(1), "kasim", 1);
        for i in 0..10u8 {
            // From different addresses: the name's limit, not the source's.
            net.source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            assert_eq!(
                failure(net.sign_in(&identity(1), "kasim", 9)),
                Failure::WrongCredentials
            );
        }
        net.source = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        match net.sign_in(&identity(1), "kasim", 1) {
            Answer::Failure {
                failure: Failure::TooManyAttempts,
                retry_after,
            } => assert!(retry_after > 0),
            other => panic!("{other:?}"),
        }
        net.now += Duration::from_secs(16 * 60);
        token(net.sign_in(&identity(1), "kasim", 1));
    }

    #[test]
    fn a_new_device_takes_the_account_and_the_old_one_is_signed_out() {
        let mut net = Net::new();
        let old = identity(1);
        let old_session = token(net.register(&old, "kasim", 1));
        let new = identity(2);
        match net.sign_in(&new, "kasim", 1) {
            Answer::Session { replaced, .. } => assert!(replaced),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            failure(net.act(&old, &old_session, Action::SignOut)),
            Failure::SessionRefused
        );
        assert_eq!(
            net.service.store.account("kasim").unwrap().unwrap().identity,
            new.public()
        );
    }

    #[test]
    fn challenges_are_used_once_and_expire() {
        let mut net = Net::new();
        let me = identity(1);
        net.register(&me, "kasim", 1);
        let nonce = net.challenge();
        let sign_in = Request::SignIn(SignIn::new(&me, SERVER, "kasim", key(1), nonce, None).unwrap());
        token(net.send(sign_in.clone()));
        assert_eq!(failure(net.send(sign_in)), Failure::ChallengeExpired, "used once");
        let nonce = net.challenge();
        net.now += CHALLENGE_LIFETIME;
        let late = Request::SignIn(SignIn::new(&me, SERVER, "kasim", key(1), nonce, None).unwrap());
        assert_eq!(failure(net.send(late)), Failure::ChallengeExpired);
    }

    #[test]
    fn signatures_bind_the_identity_key_and_this_server() {
        let mut net = Net::new();
        let me = identity(1);
        let session = token(net.register(&me, "kasim", 1));
        let elsewhere = Request::Register(Register::new(&me, "other.example.org", "ayse", password(2)).unwrap());
        assert_eq!(failure(net.send(elsewhere)), Failure::Malformed);
        // The token without the identity key is not enough.
        assert_eq!(
            failure(net.act(&identity(2), &session, Action::SignOut)),
            Failure::SessionRefused
        );
    }

    #[test]
    fn passwords_change_and_accounts_go_with_everything_they_had() {
        let mut net = Net::new();
        let me = identity(1);
        let kept = token(net.register(&me, "kasim", 1));
        let other = token(net.sign_in(&me, "kasim", 1));
        let change = Action::ChangePassword {
            auth_key: key(1),
            new: password(3),
        };
        assert!(matches!(net.act(&me, &kept, change), Answer::Done));
        assert_eq!(
            failure(net.act(&me, &other, Action::SignOut)),
            Failure::SessionRefused,
            "others end"
        );
        assert_eq!(failure(net.sign_in(&me, "kasim", 1)), Failure::WrongCredentials);
        token(net.sign_in(&me, "kasim", 3));

        assert_eq!(
            failure(net.act(&me, &kept, Action::Delete { auth_key: key(1) })),
            Failure::WrongCredentials
        );
        assert!(matches!(
            net.act(&me, &kept, Action::Delete { auth_key: key(3) }),
            Answer::Done
        ));
        assert!(net.service.store.account("kasim").unwrap().is_none());
        assert_eq!(
            failure(net.register(&identity(2), "kasim", 4)),
            Failure::NameTaken,
            "quarantine"
        );
        let dump = net.service.store.dump();
        assert!(!dump.iter().any(|value| value == me.public().as_bytes()), "no key left");
    }

    /// The gate of stage 1: after registrations and sign ins the database holds only what
    /// docs/architecture.md §3 lists, and never an auth key, a token or an address.
    #[test]
    fn the_database_holds_only_what_it_may() {
        let mut net = Net::new();
        let me = identity(1);
        let session = token(net.register(&me, "kasim", 1));
        token(net.sign_in(&me, "kasim", 1));
        net.sign_in(&me, "kasim", 9);
        let schema: Vec<(String, Vec<String>)> = net.service.store.schema();
        let expected = [
            (
                "accounts",
                &[
                    "name",
                    "identity",
                    "salt",
                    "memory_kib",
                    "iterations",
                    "parallelism",
                    "verifier",
                    "verifier_salt",
                    "created_day",
                ][..],
            ),
            ("meta", &["key", "value"][..]),
            ("quarantine", &["name", "until_day"][..]),
            ("sessions", &["token_hash", "name", "identity", "last_day"][..]),
        ];
        assert_eq!(
            schema,
            expected
                .iter()
                .map(|(t, c)| (t.to_string(), c.iter().map(|c| c.to_string()).collect()))
                .collect::<Vec<_>>()
        );
        let dump = net.service.store.dump();
        let contains = |needle: &[u8]| {
            dump.iter()
                .any(|value| value.windows(needle.len()).any(|w| w == needle))
        };
        assert!(!contains(key(1).expose()), "no auth key");
        assert!(!contains(session.expose()), "no token");
        assert!(!contains(b"192.0.2.1") && !contains(&[192, 0, 2, 1]), "no address");
    }
}
