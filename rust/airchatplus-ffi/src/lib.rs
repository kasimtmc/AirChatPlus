//! UniFFI interface of the AirChat+ core.
//!
//! Keep this layer thin: type conversions only, no protocol logic. Secrets that cross the boundary
//! (the password, the identity seed, the session token) are wiped on the Rust side once used; the
//! platform must wipe its own copies.

use std::sync::Arc;

use airchat_protocol::{
    crypto::{CryptoError, SecretBytes},
    identity::Identity,
};
use airchatplus_core::account::{self, ClientError, Session, Unreachable};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Carries requests to the server; the platform implements it.
#[uniffi::export(foreign)]
pub trait Transport: Send + Sync {
    /// POSTs `request` to the server's account endpoint and returns the body of the answer.
    fn post(&self, request: Vec<u8>) -> Result<Vec<u8>, NetworkError>;
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NetworkError {
    #[error("the server could not be reached")]
    Unreachable,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for NetworkError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unreachable
    }
}

struct Carrier(Arc<dyn Transport>);

impl account::Transport for Carrier {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.0.post(request.to_vec()).map_err(|_| Unreachable)
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AccountError {
    #[error("not a valid name")]
    InvalidName,
    #[error("not a valid server name")]
    InvalidServer,
    #[error("the password is too short")]
    PasswordTooShort,
    #[error("the name is taken")]
    NameTaken,
    #[error("wrong name or password")]
    WrongCredentials,
    #[error("too many attempts")]
    TooManyAttempts { retry_after_seconds: u32 },
    #[error("the session is no longer valid")]
    SessionRefused,
    #[error("the server refused")]
    Refused,
    #[error("the server could not be reached")]
    Unreachable,
    #[error("the server and this device do not understand each other")]
    Protocol,
    #[error("a cryptographic operation failed")]
    Crypto,
    #[error("the stored session is corrupted")]
    CorruptSession,
}

impl From<ClientError> for AccountError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::InvalidName => Self::InvalidName,
            ClientError::InvalidServer => Self::InvalidServer,
            ClientError::PasswordTooShort => Self::PasswordTooShort,
            ClientError::NameTaken => Self::NameTaken,
            ClientError::WrongCredentials => Self::WrongCredentials,
            ClientError::TooManyAttempts { retry_after } => Self::TooManyAttempts {
                retry_after_seconds: retry_after,
            },
            ClientError::SessionRefused => Self::SessionRefused,
            ClientError::Refused => Self::Refused,
            ClientError::Unreachable => Self::Unreachable,
            ClientError::Protocol => Self::Protocol,
            ClientError::Crypto(_) => Self::Crypto,
        }
    }
}

impl From<CryptoError> for AccountError {
    fn from(_: CryptoError) -> Self {
        Self::CorruptSession
    }
}

/// A signed-in account as the platform stores it, encrypted: `seed` is the identity's private key.
#[derive(uniffi::Record)]
pub struct StoredSession {
    pub server: String,
    pub name: String,
    pub seed: Vec<u8>,
    pub token: Vec<u8>,
}

impl From<Session> for StoredSession {
    fn from(session: Session) -> Self {
        Self {
            server: session.server,
            name: session.name,
            seed: session.identity.seed().expose().to_vec(),
            token: session.token.expose().to_vec(),
        }
    }
}

impl TryFrom<StoredSession> for Session {
    type Error = AccountError;

    fn try_from(stored: StoredSession) -> Result<Self, AccountError> {
        let seed = Zeroizing::new(stored.seed);
        let token = Zeroizing::new(stored.token);
        Ok(Self {
            server: stored.server,
            name: stored.name,
            identity: Identity::from_seed(SecretBytes::from_slice(&seed)?),
            token: SecretBytes::from_slice(&token)?,
        })
    }
}

#[derive(uniffi::Record)]
pub struct SignedIn {
    pub session: StoredSession,
    /// The account had another key, which this sign in replaced, signing out any other device.
    pub replaced: bool,
}

/// The shortest password, in characters, so the UI can check before calling in.
#[uniffi::export]
pub fn min_password_chars() -> u32 {
    account::MIN_PASSWORD_CHARS as u32
}

/// The name as the server knows it (trimmed, lowercased), or `InvalidName`.
#[uniffi::export]
pub fn normalize_name(typed: String) -> Result<String, AccountError> {
    Ok(account::normalize_name(&typed)?)
}

/// Creates the account `name@server` and signs in. Slow (key derivation) and blocking: call it off
/// the main thread.
#[uniffi::export]
pub fn register(
    transport: Arc<dyn Transport>,
    server: String,
    name: String,
    password: String,
) -> Result<StoredSession, AccountError> {
    let password = Zeroizing::new(password);
    Ok(account::register(&Carrier(transport), &server, &name, &password)?.into())
}

/// Signs in to `name@server` with a new identity. Slow and blocking, as [`register`].
#[uniffi::export]
pub fn sign_in(
    transport: Arc<dyn Transport>,
    server: String,
    name: String,
    password: String,
) -> Result<SignedIn, AccountError> {
    let password = Zeroizing::new(password);
    let signed_in = account::sign_in(&Carrier(transport), &server, &name, &password)?;
    Ok(SignedIn {
        session: signed_in.session.into(),
        replaced: signed_in.replaced,
    })
}

/// Ends the session at the server. Blocking.
#[uniffi::export]
pub fn sign_out(transport: Arc<dyn Transport>, session: StoredSession) -> Result<(), AccountError> {
    Ok(Session::try_from(session)?.sign_out(&Carrier(transport))?)
}
