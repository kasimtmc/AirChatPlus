//! The account, mail and file service (protocol §13, §14, §18): one request's bytes in, one answer's
//! bytes out, and what a mailbox connection needs. No I/O but the store; time is given, so tests can move
//! it.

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
    drop::{self, FileAnswer, FileRequest, MAX_CHUNKS, SEALED_CHUNK_LEN},
    mail::{self, DELIVERY_KEY_LEN},
};

use crate::{
    limits::Limits,
    store::{Account, Store, VERIFIER_LEN, Waiting},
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
/// How long mail, requests and files wait at most (M-5).
pub const MAIL_DAYS: i64 = drop::KEEP_DAYS;
/// Bytes of one account's files not taken yet, at most (§18.2).
const MAX_FILES_WAITING: u64 = 1 << 30;
/// Requests waiting for one account at most (§14.5).
const MAX_REQUESTS: u64 = 50;
/// Mail waiting for one account at most: about 160 MB of the largest mail. Beyond it a deposit is
/// refused, so no contact can fill the server's disk.
const MAX_MAIL: u64 = 10_000;
/// Group delivery keys one account holds at most, besides its contacts' one (§16.2).
const MAX_GROUP_DELIVERY_KEYS: u64 = 64;
/// What a mailbox connection sends at once at most.
pub const WAITING_BATCH: u32 = 64;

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
    /// Accounts whose mailbox connections should look again since [`Service::take_changes`] last
    /// ran: something was deposited for them, or a session of theirs ended.
    changes: Vec<String>,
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
            changes: Vec::new(),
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
            Request::Lookup { name } => {
                if let Some(seconds) = self.limits.ask(source, now) {
                    return wait(seconds);
                }
                let account = self.store.account(&name)?;
                Ok(match (account, self.store.static_key(&name)?) {
                    (Some(account), Some(static_key)) => Answer::Keys {
                        identity: account.identity,
                        static_key,
                    },
                    _ => Answer::Failure {
                        failure: Failure::Refused,
                        retry_after: 0,
                    },
                })
            }
            Request::Deposit {
                name,
                delivery_key,
                mail,
            } => self.deposit(&name, &delivery_key, &mail, source, now, today),
            Request::DepositRequest { name, request } => {
                if let Some(seconds) = self.limits.request(source, now) {
                    return wait(seconds);
                }
                if self.store.account(&name)?.is_none() || self.store.waiting_count(&name, true)? >= MAX_REQUESTS {
                    return refuse(Failure::Refused);
                }
                self.store.deposit(&name, true, &request, today)?;
                self.changes.push(name);
                Ok(Answer::Done)
            }
        }
    }

    /// Mail for `name`, if it shows one of the account's delivery keys (§14.4, §16.2). An unknown
    /// name and a wrong key are refused alike, after the same hash and lookups.
    fn deposit(
        &mut self,
        name: &str,
        delivery_key: &SecretBytes<DELIVERY_KEY_LEN>,
        body: &[u8],
        source: IpAddr,
        now: Instant,
        today: i64,
    ) -> Outcome {
        if let Some(seconds) = self.limits.deposit(source, now) {
            return wait(seconds);
        }
        let shown = mail::delivery_key_hash(delivery_key);
        let expected = self.store.delivery_key_hash(name)?;
        let contacts = expected.is_some_and(|expected| equal_in_constant_time(&shown, &expected));
        let group = self.store.has_group_delivery_key(name, &shown)?;
        if !(contacts || group) || self.store.waiting_count(name, false)? >= MAX_MAIL {
            return refuse(Failure::Refused);
        }
        self.store.deposit(name, false, body, today)?;
        self.changes.push(name.to_owned());
        Ok(Answer::Done)
    }

    /// The accounts whose mailbox connections should look again (new mail, or a session ended)
    /// since the last call.
    pub fn take_changes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.changes)
    }

    /// Whether `source` may join a relay room now (§15.2).
    pub fn may_join(&mut self, source: IpAddr, now: Instant) -> bool {
        self.limits.join(source, now).is_none()
    }

    /// A challenge for a mailbox connection to answer (§14.6).
    pub fn mailbox_challenge(&mut self, now: Instant) -> Result<[u8; NONCE_LEN], ServiceError> {
        self.new_challenge(now)
    }

    /// Checks a mailbox connection's first frame, answering `nonce`: the account's name and the
    /// session's token hash, to check later that the session still holds.
    pub fn open_mailbox(
        &mut self,
        authorized: &Authorized,
        nonce: &[u8; NONCE_LEN],
        now: Instant,
        today: i64,
    ) -> Result<(String, [u8; 32]), Failure> {
        let token_hash = sha256(&[authorized.token.expose()]);
        let session = self.store.session(&token_hash).map_err(|_| Failure::Malformed)?;
        let Some(session) = session else {
            return Err(Failure::SessionRefused);
        };
        if !matches!(authorized.action, Action::OpenMailbox) || authorized.nonce != *nonce {
            return Err(Failure::Malformed);
        }
        if !authorized.verify(&session.identity, &self.server) {
            return Err(Failure::SessionRefused);
        }
        if !self.take_challenge(nonce, now) {
            return Err(Failure::ChallengeExpired);
        }
        self.store
            .touch_session(&token_hash, today)
            .map_err(|_| Failure::Malformed)?;
        Ok((session.name, token_hash))
    }

    /// Whether the session a mailbox connection opened with still holds.
    pub fn session_holds(&self, token_hash: &[u8; 32]) -> bool {
        self.store.session(token_hash).is_ok_and(|session| session.is_some())
    }

    /// What waits for `name` after the id `after`.
    pub fn waiting(&self, name: &str, after: i64) -> Result<Vec<Waiting>, ServiceError> {
        Ok(self.store.waiting(name, after, WAITING_BATCH)?)
    }

    pub fn taken(&self, name: &str, id: i64) -> Result<(), ServiceError> {
        Ok(self.store.taken(name, id)?)
    }

    /// Every value the store keeps, for tests that look for what must never be kept.
    #[cfg(any(test, feature = "test-util"))]
    pub fn store_dump(&self) -> Vec<Vec<u8>> {
        self.store.dump()
    }

    /// Bytes of an account's files not taken yet, for tests.
    #[cfg(any(test, feature = "test-util"))]
    pub fn files_waiting(&self, owner: &str) -> u64 {
        self.store.files_waiting(owner).unwrap_or(0)
    }

    /// Deletes mail, requests and files older than [`MAIL_DAYS`]; run it daily.
    pub fn expire(&self, today: i64) -> Result<(), ServiceError> {
        Ok(self.store.expire(today - MAIL_DAYS, today)?)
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
            self.changes.push(account.name.clone());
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
            Action::SignOut => {
                self.store.delete_session(&token_hash)?;
                self.changes.push(session.name.clone());
            }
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
                self.changes.push(session.name.clone());
            }
            Action::PublishStaticKey(key) => {
                if !key.vouched_by(&session.identity) {
                    return refuse(Failure::Malformed);
                }
                // Only newer versions; the same one again is a harmless repeat.
                match self.store.static_key(&session.name)? {
                    Some(held) if held.version > key.version => return refuse(Failure::Refused),
                    Some(held) if held.version == key.version && held != *key => return refuse(Failure::Refused),
                    _ => self.store.set_static_key(&session.name, key)?,
                }
            }
            Action::SetDeliveryKey { hash } => self.store.set_delivery_key_hash(&session.name, hash)?,
            Action::AddDeliveryKey { hash } => {
                let held = self.store.has_group_delivery_key(&session.name, hash)?;
                if !held && self.store.group_delivery_key_count(&session.name)? >= MAX_GROUP_DELIVERY_KEYS {
                    return refuse(Failure::Refused);
                }
                self.store.add_group_delivery_key(&session.name, hash)?;
            }
            Action::RemoveDeliveryKey { hash } => self.store.remove_group_delivery_key(&session.name, hash)?,
            Action::StoreFile { length, tokens } => return self.store_file(&session.name, *length, tokens, today),
            // Only as the first frame of a mailbox connection.
            Action::OpenMailbox => return refuse(Failure::Malformed),
        }
        Ok(Answer::Done)
    }

    /// Room for a file (§18.2): whole sealed chunks, at most 64 MiB of them, within the account's
    /// 1 GiB of files not taken yet.
    fn store_file(&mut self, owner: &str, length: u32, tokens: &[[u8; 32]], today: i64) -> Outcome {
        let length64 = u64::from(length);
        let whole = length64 > 0
            && length64.is_multiple_of(SEALED_CHUNK_LEN as u64)
            && length64 <= MAX_CHUNKS * SEALED_CHUNK_LEN as u64;
        if !whole || self.store.files_waiting(owner)? + length64 > MAX_FILES_WAITING {
            return refuse(Failure::Refused);
        }
        let file = random::array::<16>()?;
        let upload = SecretBytes::<32>::random()?;
        self.store
            .insert_file(&file, owner, length, &sha256(&[upload.expose()]), tokens, today)?;
        Ok(Answer::FileStored { file, upload })
    }

    /// A frame of the files endpoint (§18.2, §18.4), not signed in. Unknown files, wrong tokens and
    /// files gone are refused alike.
    pub fn handle_file(&mut self, body: &[u8], source: IpAddr, now: Instant) -> Vec<u8> {
        let refused = FileAnswer::Failure(Failure::Refused);
        let answer = match FileRequest::decode(body) {
            Err(_) => FileAnswer::Failure(Failure::Malformed),
            Ok(_) if self.limits.deposit(source, now).is_some() => FileAnswer::Failure(Failure::TooManyAttempts),
            Ok(request) => self.file_answer(request).unwrap_or(refused),
        };
        answer.encode()
    }

    fn file_answer(&mut self, request: FileRequest) -> Result<FileAnswer, ServiceError> {
        let refused = FileAnswer::Failure(Failure::Refused);
        Ok(match request {
            FileRequest::Upload { file, upload, content } => match self.store.file(&file)? {
                Some((length, upload_hash, false))
                    if equal_in_constant_time(&sha256(&[&upload[..]]), &upload_hash)
                        && content.len() as u64 == length =>
                {
                    self.store.put_file_content(&file, &content)?;
                    FileAnswer::Done
                }
                _ => refused,
            },
            FileRequest::Download { file, token } => match self.store.file_content(&file, &drop::token_hash(&token))? {
                Some(content) => FileAnswer::Content(content),
                None => refused,
            },
            FileRequest::Taken { file, token } => {
                if self.store.take_file(&file, &drop::token_hash(&token))? {
                    FileAnswer::Done
                } else {
                    refused
                }
            }
        })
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

    use airchat_protocol::{
        crypto::kem::DecapsulationKey,
        identity::Identity,
        mail::{REQUEST_LEN, SignedStaticKey},
    };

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

        /// An account with a published static key (version `version`) and delivery key `byte`.
        fn mail_account(&mut self, me: &Identity, name: &str, byte: u8) -> SecretBytes<32> {
            let session = token(self.register(me, name, byte));
            assert!(matches!(
                self.act(me, &session, Action::PublishStaticKey(static_key(me, 1))),
                Answer::Done
            ));
            let hash = mail::delivery_key_hash(&key(byte));
            assert!(matches!(
                self.act(me, &session, Action::SetDeliveryKey { hash }),
                Answer::Done
            ));
            session
        }

        fn deposit(&mut self, name: &str, byte: u8, mail: Vec<u8>) -> Answer {
            self.send(Request::Deposit {
                name: name.into(),
                delivery_key: key(byte),
                mail,
            })
        }

        fn lookup(&mut self, name: &str) -> Answer {
            self.send(Request::Lookup { name: name.into() })
        }
    }

    fn static_key(me: &Identity, version: u32) -> SignedStaticKey {
        let kem = DecapsulationKey::from_seed(SecretBytes::from_slice(&[version as u8; 32]).unwrap()).unwrap();
        SignedStaticKey::new(me, version, kem.encapsulation_key())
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

    #[test]
    fn lookups_give_published_keys_only() {
        let mut net = Net::new();
        let me = identity(1);
        let session = token(net.register(&me, "kasim", 1));
        assert_eq!(failure(net.lookup("kasim")), Failure::Refused, "nothing published yet");
        assert_eq!(failure(net.lookup("nobody")), Failure::Refused);
        assert!(matches!(
            net.act(&me, &session, Action::PublishStaticKey(static_key(&me, 2))),
            Answer::Done
        ));
        match net.lookup("kasim") {
            Answer::Keys { identity, static_key } => {
                assert_eq!(identity, me.public());
                assert_eq!(static_key.version, 2);
                assert!(static_key.vouched_by(&me.public()));
            }
            other => panic!("{other:?}"),
        }
        // Not a key someone else signed, nor an older version.
        assert_eq!(
            failure(net.act(&me, &session, Action::PublishStaticKey(static_key(&identity(2), 3)))),
            Failure::Malformed
        );
        assert_eq!(
            failure(net.act(&me, &session, Action::PublishStaticKey(static_key(&me, 1)))),
            Failure::Refused
        );
        assert!(
            matches!(
                net.act(&me, &session, Action::PublishStaticKey(static_key(&me, 2))),
                Answer::Done
            ),
            "the same again is a repeat"
        );
    }

    #[test]
    fn group_delivery_keys_are_added_counted_and_removed() {
        let mut net = Net::new();
        let me = identity(1);
        let session = net.mail_account(&me, "kasim", 7);
        let add = |byte: u8| Action::AddDeliveryKey {
            hash: mail::delivery_key_hash(&key(byte)),
        };
        assert!(matches!(net.act(&me, &session, add(20)), Answer::Done));
        assert!(matches!(net.deposit("kasim", 20, vec![1; 2048]), Answer::Done));
        // The contacts' key still works beside it.
        assert!(matches!(net.deposit("kasim", 7, vec![2; 2048]), Answer::Done));
        let remove = Action::RemoveDeliveryKey {
            hash: mail::delivery_key_hash(&key(20)),
        };
        assert!(matches!(net.act(&me, &session, remove), Answer::Done));
        assert_eq!(failure(net.deposit("kasim", 20, vec![3; 2048])), Failure::Refused);
        // At most 64; adding one held again is a harmless repeat.
        for byte in 100..164 {
            assert!(matches!(net.act(&me, &session, add(byte)), Answer::Done));
        }
        assert_eq!(failure(net.act(&me, &session, add(200))), Failure::Refused);
        assert!(matches!(net.act(&me, &session, add(100)), Answer::Done));
        // Another account's key opens nothing here.
        net.mail_account(&identity(2), "ayse", 8);
        assert_eq!(failure(net.deposit("ayse", 100, vec![4; 2048])), Failure::Refused);
    }

    #[test]
    fn files_wait_until_every_token_took_them() {
        use airchat_protocol::drop::{FileAnswer, FileRequest, SEALED_CHUNK_LEN, token_hash};
        use zeroize::Zeroizing;
        let mut net = Net::new();
        let me = identity(1);
        let session = net.mail_account(&me, "kasim", 7);
        let (one, two) = ([0x31; 32], [0x32; 32]);
        let store = |net: &mut Net, length: u32, tokens: Vec<[u8; 32]>| {
            net.act(&me, &session, Action::StoreFile { length, tokens })
        };
        // Whole sealed chunks only.
        assert_eq!(failure(store(&mut net, 100, vec![token_hash(&one)])), Failure::Refused);
        let Answer::FileStored { file, upload } = store(
            &mut net,
            2 * SEALED_CHUNK_LEN as u32,
            vec![token_hash(&one), token_hash(&two)],
        ) else {
            panic!()
        };
        let source = net.source;
        let mut files = |request: FileRequest| {
            FileAnswer::decode(&net.service.handle_file(&request.encode(), source, Instant::now())).unwrap()
        };
        let content = vec![0xc5; 2 * SEALED_CHUNK_LEN];
        // A wrong upload token or length is refused; nothing is to be had before the upload.
        let wrong = FileRequest::Upload {
            file,
            upload: Zeroizing::new([0; 32]),
            content: content.clone(),
        };
        assert_eq!(files(wrong), FileAnswer::Failure(Failure::Refused));
        let download = |token: [u8; 32]| FileRequest::Download {
            file,
            token: Zeroizing::new(token),
        };
        assert_eq!(files(download(one)), FileAnswer::Failure(Failure::Refused));
        let upload_frame = FileRequest::Upload {
            file,
            upload: Zeroizing::new(*upload.expose()),
            content: content.clone(),
        };
        assert_eq!(files(upload_frame.clone()), FileAnswer::Done);
        assert_eq!(files(upload_frame), FileAnswer::Failure(Failure::Refused), "once");
        assert_eq!(files(download(one)), FileAnswer::Content(content.clone()));
        assert_eq!(files(download([0x33; 32])), FileAnswer::Failure(Failure::Refused));
        let taken = |token: [u8; 32]| FileRequest::Taken {
            file,
            token: Zeroizing::new(token),
        };
        assert_eq!(files(taken(one)), FileAnswer::Done);
        assert_eq!(files(download(one)), FileAnswer::Failure(Failure::Refused), "spent");
        assert_eq!(files(download(two)), FileAnswer::Content(content));
        assert_eq!(files(taken(two)), FileAnswer::Done);
        // The last token took it: the file is gone.
        assert!(net.service.store.file(&file).unwrap().is_none());
    }

    #[test]
    fn files_have_a_quota_and_go_after_seven_days() {
        use airchat_protocol::drop::{MAX_CHUNKS, SEALED_CHUNK_LEN, token_hash};
        let mut net = Net::new();
        let me = identity(1);
        let session = net.mail_account(&me, "kasim", 7);
        let largest = (MAX_CHUNKS as usize * SEALED_CHUNK_LEN) as u32;
        let mut store = |length: u32| {
            net.act(
                &me,
                &session,
                Action::StoreFile {
                    length,
                    tokens: vec![token_hash(&[1; 32])],
                },
            )
        };
        assert_eq!(
            failure(store(largest + SEALED_CHUNK_LEN as u32)),
            Failure::Refused,
            "over 64 MiB"
        );
        // 1 GiB is about 15.6 files of 64 MiB.
        for _ in 0..15 {
            assert!(matches!(store(largest), Answer::FileStored { .. }));
        }
        assert_eq!(failure(store(largest)), Failure::Refused, "over 1 GiB");
        net.service.expire(TODAY + MAIL_DAYS + 1).unwrap();
        assert_eq!(net.service.store.files_waiting("kasim").unwrap(), 0);
    }

    #[test]
    fn deposits_need_the_delivery_key_and_refuse_alike() {
        let mut net = Net::new();
        let me = identity(1);
        net.mail_account(&me, "kasim", 7);
        assert_eq!(
            failure(net.deposit("kasim", 8, vec![0; 2048])),
            Failure::Refused,
            "wrong key"
        );
        assert_eq!(
            failure(net.deposit("nobody", 7, vec![0; 2048])),
            Failure::Refused,
            "no account"
        );
        assert!(net.service.take_changes().is_empty());
        assert!(matches!(net.deposit("kasim", 7, vec![1; 2048]), Answer::Done));
        assert!(matches!(net.deposit("kasim", 7, vec![2; 4096]), Answer::Done));
        assert_eq!(net.service.take_changes(), ["kasim", "kasim"]);
        let waiting = net.service.waiting("kasim", 0).unwrap();
        assert_eq!(waiting.len(), 2);
        assert!(matches!(&waiting[0], Waiting::Mail { mail, .. } if mail == &vec![1; 2048]));
    }

    #[test]
    fn requests_are_limited_per_account() {
        let mut net = Net::new();
        net.register(&identity(1), "kasim", 1);
        for i in 0..MAX_REQUESTS {
            net.source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i as u8));
            let request = Request::DepositRequest {
                name: "kasim".into(),
                request: vec![i as u8; REQUEST_LEN],
            };
            assert!(matches!(net.send(request), Answer::Done), "request {i}");
        }
        let one_more = Request::DepositRequest {
            name: "kasim".into(),
            request: vec![0; REQUEST_LEN],
        };
        assert_eq!(failure(net.send(one_more.clone())), Failure::Refused);
        let unknown = Request::DepositRequest {
            name: "nobody".into(),
            request: vec![0; REQUEST_LEN],
        };
        assert_eq!(failure(net.send(unknown)), Failure::Refused, "alike");
        // And per source.
        net.source = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        net.register(&identity(2), "ayse", 2);
        let to_ayse = Request::DepositRequest {
            name: "ayse".into(),
            request: vec![0; REQUEST_LEN],
        };
        for _ in 0..20 {
            assert!(matches!(net.send(to_ayse.clone()), Answer::Done));
        }
        assert_eq!(failure(net.send(to_ayse)), Failure::TooManyAttempts);
    }

    #[test]
    fn a_mailbox_opens_with_its_session_and_takes_only_its_own() {
        let mut net = Net::new();
        let me = identity(1);
        let session = net.mail_account(&me, "kasim", 7);
        let other = identity(2);
        let other_session = net.mail_account(&other, "ayse", 8);
        net.deposit("kasim", 7, vec![1; 2048]);
        net.deposit("ayse", 8, vec![2; 2048]);
        let open = |net: &mut Net, who: &Identity, token: &SecretBytes<32>, action: Action| {
            let nonce = net.service.mailbox_challenge(net.now).unwrap();
            let authorized = Authorized::new(who, SERVER, token.clone(), nonce, action).unwrap();
            net.service.open_mailbox(&authorized, &nonce, net.now, TODAY)
        };
        assert_eq!(open(&mut net, &me, &session, Action::SignOut), Err(Failure::Malformed));
        assert_eq!(
            open(&mut net, &other, &session, Action::OpenMailbox),
            Err(Failure::SessionRefused),
            "the token without its key"
        );
        let (name, token_hash) = open(&mut net, &me, &session, Action::OpenMailbox).unwrap();
        assert_eq!(name, "kasim");
        assert!(net.service.session_holds(&token_hash));
        // A nonce issued for another connection does not open this one.
        let nonce = net.service.mailbox_challenge(net.now).unwrap();
        let elsewhere = net.service.mailbox_challenge(net.now).unwrap();
        let authorized = Authorized::new(&me, SERVER, session.clone(), elsewhere, Action::OpenMailbox).unwrap();
        assert_eq!(
            net.service.open_mailbox(&authorized, &nonce, net.now, TODAY),
            Err(Failure::Malformed)
        );

        let ayse_mail = match &net.service.waiting("ayse", 0).unwrap()[0] {
            Waiting::Mail { id, .. } => *id,
            other => panic!("{other:?}"),
        };
        net.service.taken("kasim", ayse_mail).unwrap();
        assert_eq!(net.service.waiting("ayse", 0).unwrap().len(), 1, "not kasim's to take");
        net.service.taken("ayse", ayse_mail).unwrap();
        assert!(net.service.waiting("ayse", 0).unwrap().is_empty());

        assert!(matches!(net.act(&me, &session, Action::SignOut), Answer::Done));
        assert!(
            !net.service.session_holds(&token_hash),
            "a closed session closes its mailbox"
        );
        assert!(matches!(net.act(&other, &other_session, Action::SignOut), Answer::Done));
    }

    #[test]
    fn a_new_device_starts_with_an_empty_mailbox() {
        let mut net = Net::new();
        let old = identity(1);
        net.mail_account(&old, "kasim", 7);
        net.deposit("kasim", 7, vec![1; 2048]);
        net.send(Request::DepositRequest {
            name: "kasim".into(),
            request: vec![0; REQUEST_LEN],
        });
        token(net.sign_in(&identity(2), "kasim", 7));
        assert!(
            net.service.waiting("kasim", 0).unwrap().is_empty(),
            "sealed to the old keys"
        );
        assert_eq!(
            failure(net.lookup("kasim")),
            Failure::Refused,
            "the old static key went too"
        );
        assert_eq!(
            failure(net.deposit("kasim", 7, vec![1; 2048])),
            Failure::Refused,
            "and the old delivery key"
        );
    }

    #[test]
    fn mail_waits_thirty_days_at_most() {
        let mut net = Net::new();
        net.mail_account(&identity(1), "kasim", 7);
        net.deposit("kasim", 7, vec![1; 2048]);
        net.service.expire(TODAY + MAIL_DAYS).unwrap();
        assert_eq!(net.service.waiting("kasim", 0).unwrap().len(), 1, "thirty days");
        net.service.expire(TODAY + MAIL_DAYS + 1).unwrap();
        assert!(net.service.waiting("kasim", 0).unwrap().is_empty());
    }

    /// The gates of stages 1 and 2: after registrations, sign ins and mail the database holds only
    /// what docs/architecture.md §3 lists (waiting ciphertext and public keys), and never an auth
    /// key, a token, a delivery key or an address.
    #[test]
    fn the_database_holds_only_what_it_may() {
        let mut net = Net::new();
        let me = identity(1);
        let session = token(net.register(&me, "kasim", 1));
        token(net.sign_in(&me, "kasim", 1));
        net.sign_in(&me, "kasim", 9);
        net.mail_account(&identity(2), "ayse", 7);
        net.deposit("ayse", 7, vec![0xee; 2048]);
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
            ("delivery_keys", &["name", "hash"][..]),
            ("file_tokens", &["file", "hash"][..]),
            (
                "files",
                &["id", "owner", "length", "upload_hash", "stored_day", "content"][..],
            ),
            ("group_delivery_keys", &["name", "hash"][..]),
            ("mailbox", &["id", "name", "request", "body", "arrived_day"][..]),
            ("meta", &["key", "value"][..]),
            ("quarantine", &["name", "until_day"][..]),
            ("sessions", &["token_hash", "name", "identity", "last_day"][..]),
            ("sqlite_sequence", &["name", "seq"][..]),
            ("static_keys", &["name", "version", "key", "signature"][..]),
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
        assert!(!contains(key(7).expose()), "no delivery key");
        assert!(!contains(session.expose()), "no token");
        assert!(!contains(b"192.0.2.1") && !contains(&[192, 0, 2, 1]), "no address");
    }
}
