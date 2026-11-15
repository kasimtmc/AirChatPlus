//! This device's AirChat+ account: the vault unlocked with the app PIN, the encrypted database, and
//! the account's keys once signed in (docs/architecture.md §4.1).
//!
//! Nothing is stored in clear: the database is SQLCipher under a key from the vault, and the
//! platform keeps only the PIN record, wrapped once more by its secure hardware.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use airchat_protocol::relay::RoomId;
use airchat_protocol::{
    account::Action,
    crypto::{CryptoError, SecretBytes, kem::DecapsulationKey, pin::PinParams},
    identity::Identity,
    mail::{self, DELIVERY_KEY_LEN, SignedStaticKey},
};
use airchat_storage::{
    FileStore, StorageError, Vault, VaultError,
    database::{self, Migration},
};
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::{
    account::{self, ClientError, Session, Transport},
    calls::CallRoom,
    mailbox::Event,
};

const DATABASE_FILE: &str = "airchatplus.db";
const FILES_DIR: &str = "files";
/// Shortest app PIN, as AirChat's.
pub const MIN_PIN_LEN: usize = 6;

/// The schema. Released: never edit a migration, append one.
const MIGRATIONS: &[Migration] = &[
    Migration::sql(
        "CREATE TABLE account (
         id INTEGER PRIMARY KEY CHECK (id = 1),
         server TEXT NOT NULL,
         name TEXT NOT NULL,
         identity_seed BLOB NOT NULL,
         token BLOB NOT NULL,
         delivery_key BLOB NOT NULL,
         delivery_key_published INTEGER NOT NULL DEFAULT 0,
         signed_in_at INTEGER NOT NULL
     );
     CREATE TABLE static_keys (
         version INTEGER PRIMARY KEY,
         seed BLOB NOT NULL,
         created_at INTEGER NOT NULL,
         published INTEGER NOT NULL DEFAULT 0
     );
     CREATE TABLE contacts (
         id INTEGER PRIMARY KEY,
         server TEXT NOT NULL,
         name TEXT NOT NULL,
         identity BLOB NOT NULL UNIQUE,
         psk BLOB NOT NULL,
         static_version INTEGER NOT NULL,
         static_key BLOB NOT NULL,
         delivery_key BLOB NOT NULL,
         prekeys_asked_at INTEGER NOT NULL DEFAULT 0,
         added_at INTEGER NOT NULL,
         UNIQUE (server, name)
     );
     CREATE TABLE sent_requests (
         id INTEGER PRIMARY KEY,
         server TEXT NOT NULL,
         name TEXT NOT NULL,
         identity BLOB NOT NULL,
         static_version INTEGER NOT NULL,
         static_key BLOB NOT NULL,
         static_signature BLOB NOT NULL,
         secret BLOB NOT NULL,
         transcript BLOB NOT NULL,
         sent_at INTEGER NOT NULL,
         UNIQUE (server, name)
     );
     CREATE TABLE received_requests (
         id INTEGER PRIMARY KEY,
         server TEXT NOT NULL,
         name TEXT NOT NULL,
         identity BLOB NOT NULL UNIQUE,
         static_version INTEGER NOT NULL,
         static_key BLOB NOT NULL,
         static_signature BLOB NOT NULL,
         delivery_key BLOB NOT NULL,
         secret BLOB NOT NULL,
         transcript BLOB NOT NULL,
         received_at INTEGER NOT NULL
     );
     CREATE TABLE own_prekeys (
         contact INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
         id INTEGER NOT NULL,
         seed BLOB NOT NULL,
         created_at INTEGER NOT NULL,
         PRIMARY KEY (contact, id)
     );
     CREATE TABLE their_prekeys (
         contact INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
         id INTEGER NOT NULL,
         key BLOB NOT NULL,
         received_at INTEGER NOT NULL,
         PRIMARY KEY (contact, id)
     );
     CREATE TABLE messages (
         id INTEGER PRIMARY KEY,
         contact INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
         message_id BLOB NOT NULL,
         outgoing INTEGER NOT NULL,
         text TEXT NOT NULL,
         sent_at INTEGER NOT NULL,
         stored_at INTEGER NOT NULL,
         delivered INTEGER NOT NULL DEFAULT 0,
         prekey INTEGER,
         UNIQUE (contact, outgoing, message_id)
     );
     CREATE TABLE outbox (
         id INTEGER PRIMARY KEY,
         contact INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
         payload BLOB NOT NULL
     );",
    ),
    // Static key renewal (§6.9): which of our static keys each contact took, and when it was last
    // told of a newer one. Contacts made so far were paired with version 0.
    Migration::sql(
        "ALTER TABLE contacts ADD COLUMN our_static_taken INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE contacts ADD COLUMN static_told_at INTEGER NOT NULL DEFAULT 0;",
    ),
    // Blocking (C-4).
    Migration::sql("ALTER TABLE contacts ADD COLUMN blocked INTEGER NOT NULL DEFAULT 0;"),
    // Files (§8.4, §15.3): a message is a file when file_size is set; its content is in the file
    // store under the message's row, `stored` bytes of it so far. Relay rooms to open or join.
    Migration::sql(
        "ALTER TABLE messages ADD COLUMN file_size INTEGER;
         ALTER TABLE messages ADD COLUMN file_sha256 BLOB;
         ALTER TABLE messages ADD COLUMN mime TEXT;
         ALTER TABLE messages ADD COLUMN file_name TEXT;
         ALTER TABLE messages ADD COLUMN stored INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE messages ADD COLUMN failed INTEGER NOT NULL DEFAULT 0;
         CREATE TABLE relays (
             room BLOB PRIMARY KEY,
             token BLOB NOT NULL,
             contact INTEGER NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
             message INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
             opener INTEGER NOT NULL,
             created_at INTEGER NOT NULL
         );",
    ),
    // Groups by mail (§16): the epochs held, members' delivery keys, the conversation and who
    // received our messages, group mail waiting to be sent, parts of updates, and our group
    // delivery keys at the server.
    Migration::sql(
        "CREATE TABLE groups (
             id INTEGER PRIMARY KEY,
             group_id BLOB NOT NULL UNIQUE,
             name TEXT NOT NULL,
             delivery_key BLOB NOT NULL,
             gone INTEGER NOT NULL DEFAULT 0,
             epoch INTEGER NOT NULL DEFAULT 0,
             created_at INTEGER NOT NULL
         );
         CREATE TABLE group_epochs (
             group_row INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
             epoch INTEGER NOT NULL,
             epoch_key BLOB NOT NULL,
             roster BLOB NOT NULL,
             superseded_at INTEGER,
             PRIMARY KEY (group_row, epoch)
         );
         CREATE TABLE group_member_keys (
             group_row INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
             identity BLOB NOT NULL,
             delivery_key BLOB NOT NULL,
             PRIMARY KEY (group_row, identity)
         );
         CREATE TABLE group_messages (
             id INTEGER PRIMARY KEY,
             group_row INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
             message_id BLOB NOT NULL,
             sender TEXT NOT NULL,
             outgoing INTEGER NOT NULL,
             kind INTEGER NOT NULL,
             text TEXT NOT NULL,
             sent_at INTEGER NOT NULL,
             stored_at INTEGER NOT NULL,
             UNIQUE (group_row, message_id)
         );
         CREATE TABLE group_receipts (
             message INTEGER NOT NULL REFERENCES group_messages(id) ON DELETE CASCADE,
             member TEXT NOT NULL,
             PRIMARY KEY (message, member)
         );
         CREATE TABLE group_outbox (
             id INTEGER PRIMARY KEY,
             group_row INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
             epoch INTEGER NOT NULL,
             member BLOB NOT NULL,
             record BLOB NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE TABLE update_parts (
             update_id BLOB NOT NULL,
             idx INTEGER NOT NULL,
             count INTEGER NOT NULL,
             data BLOB NOT NULL,
             received_at INTEGER NOT NULL,
             PRIMARY KEY (update_id, idx)
         );
         CREATE TABLE group_keys (
             delivery_key BLOB PRIMARY KEY,
             added INTEGER NOT NULL DEFAULT 0,
             remove_at INTEGER
         );",
    ),
    // Groups deleted by an admin, remembered a while (§16.3); each epoch's update id and whether
    // it was ours, for two updates of one epoch (§9.2); the epoch our group messages were sealed
    // in; group mail of an epoch not held yet, kept to be tried again; group files (§16.4): a group
    // message is a file when file_size is set, its content in the file store under the message's
    // row negated; and files at the server (§18): uploads to make, with a token per recipient, and
    // downloads to make. (Migration 4's relays table is no longer used: files left the relay.)
    Migration::sql(
        "ALTER TABLE groups ADD COLUMN deleted_at INTEGER;
         ALTER TABLE group_epochs ADD COLUMN update_id BLOB;
         ALTER TABLE group_epochs ADD COLUMN ours INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE group_messages ADD COLUMN epoch INTEGER;
         CREATE TABLE held_mail (
             id INTEGER PRIMARY KEY,
             mail BLOB NOT NULL,
             received_at INTEGER NOT NULL
         );
         ALTER TABLE group_messages ADD COLUMN file_size INTEGER;
         ALTER TABLE group_messages ADD COLUMN file_sha256 BLOB;
         ALTER TABLE group_messages ADD COLUMN mime TEXT;
         ALTER TABLE group_messages ADD COLUMN file_name TEXT;
         ALTER TABLE group_messages ADD COLUMN stored INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE group_messages ADD COLUMN failed INTEGER NOT NULL DEFAULT 0;
         CREATE TABLE uploads (
             id INTEGER PRIMARY KEY,
             message INTEGER REFERENCES messages(id) ON DELETE CASCADE,
             group_message INTEGER REFERENCES group_messages(id) ON DELETE CASCADE,
             contact INTEGER REFERENCES contacts(id) ON DELETE CASCADE,
             key BLOB NOT NULL,
             file BLOB,
             upload BLOB,
             created_at INTEGER NOT NULL
         );
         CREATE TABLE upload_tokens (
             upload INTEGER NOT NULL REFERENCES uploads(id) ON DELETE CASCADE,
             member BLOB NOT NULL,
             token BLOB NOT NULL,
             PRIMARY KEY (upload, member)
         );
         CREATE TABLE downloads (
             id INTEGER PRIMARY KEY,
             message INTEGER REFERENCES messages(id) ON DELETE CASCADE,
             group_message INTEGER REFERENCES group_messages(id) ON DELETE CASCADE,
             server TEXT NOT NULL,
             file BLOB NOT NULL,
             token BLOB NOT NULL,
             key BLOB NOT NULL,
             created_at INTEGER NOT NULL
         );",
    ),
    Migration::sql(
        "CREATE TABLE call_log (
             id INTEGER PRIMARY KEY,
             stream BLOB NOT NULL UNIQUE,
             contact INTEGER REFERENCES contacts(id) ON DELETE CASCADE,
             group_row INTEGER REFERENCES groups(id) ON DELETE CASCADE,
             outgoing INTEGER NOT NULL,
             video INTEGER NOT NULL,
             started_at INTEGER NOT NULL,
             answered_at INTEGER,
             ended_at INTEGER,
             declined INTEGER NOT NULL DEFAULT 0
         );",
    ),
    Migration::sql("CREATE TABLE settings (key TEXT PRIMARY KEY, value INTEGER NOT NULL);"),
    Migration::sql(
        "ALTER TABLE messages ADD COLUMN played_at INTEGER;
         ALTER TABLE messages ADD COLUMN expired INTEGER NOT NULL DEFAULT 0;",
    ),
];

/// Every table that belongs to the signed-in account; signing out empties them.
const ACCOUNT_TABLES: &[&str] = &[
    "call_log",
    "downloads",
    "upload_tokens",
    "uploads",
    "held_mail",
    "group_receipts",
    "group_messages",
    "group_outbox",
    "group_member_keys",
    "group_epochs",
    "groups",
    "group_keys",
    "update_parts",
    "relays",
    "outbox",
    "messages",
    "their_prekeys",
    "own_prekeys",
    "received_requests",
    "sent_requests",
    "contacts",
    "static_keys",
    "account",
];

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("this device already has its storage")]
    AlreadyExists,
    #[error("this device has no storage yet")]
    NotFound,
    #[error("the PIN must have at least {MIN_PIN_LEN} characters")]
    PinTooShort,
    #[error("already signed in")]
    SignedIn,
    #[error("not signed in")]
    NotSignedIn,
    #[error("not a valid address")]
    InvalidAddress,
    #[error("contacts on other servers come with federation")]
    OtherServer,
    #[error("already a contact")]
    AlreadyContact,
    #[error("no such contact or request")]
    NoSuch,
    #[error("a message must have 1 to 8192 bytes")]
    InvalidMessage,
    #[error("the contact is blocked")]
    Blocked,
    #[error("only an admin of the group may")]
    NotAdmin,
    #[error("a call is on already")]
    Busy,
    #[error(transparent)]
    Group(#[from] airchat_protocol::group::GroupError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Client(#[from] ClientError),
}

impl From<rusqlite::Error> for DeviceError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.into())
    }
}

impl From<airchat_protocol::mail::MailError> for DeviceError {
    fn from(error: airchat_protocol::mail::MailError) -> Self {
        match error {
            airchat_protocol::mail::MailError::Crypto(error) => error.into(),
            _ => Self::Client(ClientError::Protocol),
        }
    }
}

impl From<airchat_protocol::link::LinkError> for DeviceError {
    fn from(_: airchat_protocol::link::LinkError) -> Self {
        Self::Client(ClientError::Protocol)
    }
}

impl From<airchat_protocol::relay::RelayError> for DeviceError {
    fn from(error: airchat_protocol::relay::RelayError) -> Self {
        match error {
            airchat_protocol::relay::RelayError::Crypto(error) => error.into(),
            _ => Self::Client(ClientError::Protocol),
        }
    }
}

impl From<CryptoError> for DeviceError {
    fn from(error: CryptoError) -> Self {
        Self::Storage(error.into())
    }
}

/// The signed-in account's own keys.
pub(crate) struct Own {
    pub session: Session,
    pub delivery_key: SecretBytes<DELIVERY_KEY_LEN>,
    /// Static keys, newest first.
    pub static_keys: Vec<(u32, DecapsulationKey)>,
}

pub struct Device {
    pub(crate) db: Connection,
    pub(crate) own: Option<Own>,
    /// Files' content, encrypted at rest, by message row.
    pub(crate) files: FileStore,
    /// The call logic (§8.5, §8.6), and the rooms of calls, by room.
    pub(crate) media: airchat_media::Media,
    pub(crate) calls: HashMap<RoomId, CallRoom>,
    /// What calls did between two looks of the platform ([`Device::call_tick`]).
    pub(crate) call_events: Vec<Event>,
    pub(crate) call_frames: Vec<(RoomId, Vec<u8>)>,
    /// The group call this device is in or that rings here (§17.2), and whether it is a video call.
    pub(crate) group_call: Option<crate::group_calls::GroupCallRoom>,
    pub(crate) group_call_video: bool,
    /// The contact whose push-to-talk plays now (§17.3), if any: the platform says.
    pub(crate) talk_listener: Option<crate::mailbox::ContactId>,
}

impl Device {
    pub fn exists(dir: &Path) -> bool {
        database_path(dir).exists()
    }

    /// Makes this device's encrypted storage, locked by `pin`; returns it with the PIN record,
    /// which the platform must keep (wrapped by its secure hardware).
    pub fn create(dir: &Path, pin: &[u8], params: PinParams) -> Result<(Self, Vec<u8>), DeviceError> {
        if Self::exists(dir) {
            return Err(DeviceError::AlreadyExists);
        }
        if pin.len() < MIN_PIN_LEN {
            return Err(DeviceError::PinTooShort);
        }
        let (vault, record) = Vault::create(pin, params)?;
        let db = database::open(&database_path(dir), &vault, MIGRATIONS)?;
        // Left by storage whose database is gone; unreadable without its key anyway.
        let _ = std::fs::remove_dir_all(dir.join(FILES_DIR));
        let files = FileStore::new(dir.join(FILES_DIR), &vault)?;
        Ok((Self::new(db, None, files), record))
    }

    pub fn unlock(dir: &Path, pin_record: &[u8], pin: &[u8]) -> Result<Self, DeviceError> {
        if !Self::exists(dir) {
            return Err(DeviceError::NotFound);
        }
        let vault = Vault::unlock_with_pin(pin_record, pin)?;
        let db = database::open(&database_path(dir), &vault, MIGRATIONS)?;
        let own = load_own(&db)?;
        let files = FileStore::new(dir.join(FILES_DIR), &vault)?;
        Ok(Self::new(db, own, files))
    }

    fn new(db: Connection, own: Option<Own>, files: FileStore) -> Self {
        Self {
            db,
            own,
            files,
            media: airchat_media::Media::default(),
            calls: HashMap::new(),
            call_events: Vec::new(),
            call_frames: Vec::new(),
            group_call: None,
            group_call_video: false,
            talk_listener: None,
        }
    }

    /// `name@server` while signed in.
    pub fn address(&self) -> Option<String> {
        self.own
            .as_ref()
            .map(|own| format!("{}@{}", own.session.name, own.session.server))
    }

    /// Creates the account `name@server`, keeps its keys here, and publishes what contacts need.
    pub fn register(
        &mut self,
        transport: &dyn Transport,
        server: &str,
        typed_name: &str,
        password: &str,
    ) -> Result<(), DeviceError> {
        if self.own.is_some() {
            return Err(DeviceError::SignedIn);
        }
        let session = account::register(transport, server, typed_name, password)?;
        self.settle(transport, session)
    }

    /// Signs in with a new identity (A-5); true if that signed out another device.
    pub fn sign_in(
        &mut self,
        transport: &dyn Transport,
        server: &str,
        typed_name: &str,
        password: &str,
    ) -> Result<bool, DeviceError> {
        if self.own.is_some() {
            return Err(DeviceError::SignedIn);
        }
        let signed_in = account::sign_in(transport, server, typed_name, password)?;
        self.settle(transport, signed_in.session)?;
        Ok(signed_in.replaced)
    }

    /// Ends the session and forgets the account on this device, whatever the server answers:
    /// without the session's keys nobody can use it. Its contacts and messages go too; signing in
    /// again makes a new identity (A-5).
    pub fn sign_out(&mut self, transport: &dyn Transport) -> Result<(), DeviceError> {
        let own = self.own.take().ok_or(DeviceError::NotSignedIn)?;
        self.calls.clear();
        self.media = airchat_media::Media::default();
        self.call_events.clear();
        self.call_frames.clear();
        self.group_call = None;
        // Group files are kept under their row negated (§16.4).
        let files: Vec<i64> = {
            let mut statement = self.db.prepare(
                "SELECT id FROM messages WHERE file_size IS NOT NULL
                 UNION ALL SELECT -id FROM group_messages WHERE file_size IS NOT NULL",
            )?;
            statement.query_map([], |row| row.get(0))?.collect::<Result<_, _>>()?
        };
        for file in files {
            self.files.delete(file)?;
        }
        let tx = self.db.transaction()?;
        for table in ACCOUNT_TABLES {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.commit()?;
        // Best effort: a session nobody holds the keys to is of no use.
        let _ = own.session.sign_out(transport);
        Ok(())
    }

    /// Publishes what is not published yet: the newest static key and the delivery key's hash.
    /// Run after signing in and whenever the server could be reached again.
    pub fn publish(&mut self, transport: &dyn Transport) -> Result<(), DeviceError> {
        let own = self.own.as_ref().ok_or(DeviceError::NotSignedIn)?;
        let unpublished: Option<u32> = self
            .db
            .query_row(
                "SELECT version FROM static_keys WHERE published = 0 ORDER BY version DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(version) = unpublished
            && let Some((_, key)) = own.static_keys.iter().find(|(v, _)| *v == version)
        {
            let signed = SignedStaticKey::new(&own.session.identity, version, key.encapsulation_key());
            own.session.act(transport, Action::PublishStaticKey(signed))?;
            self.db
                .execute("UPDATE static_keys SET published = 1 WHERE version <= ?1", [version])?;
        }
        let published: bool = self
            .db
            .query_row("SELECT delivery_key_published FROM account", [], |row| row.get(0))?;
        if !published {
            let hash = mail::delivery_key_hash(&own.delivery_key);
            own.session.act(transport, Action::SetDeliveryKey { hash })?;
            self.db.execute("UPDATE account SET delivery_key_published = 1", [])?;
        }
        self.publish_group_keys(transport)
    }

    pub(crate) fn own(&self) -> Result<&Own, DeviceError> {
        self.own.as_ref().ok_or(DeviceError::NotSignedIn)
    }

    /// Keeps a new session with a first static key and delivery key, then publishes them.
    fn settle(&mut self, transport: &dyn Transport, session: Session) -> Result<(), DeviceError> {
        let delivery_key = SecretBytes::<DELIVERY_KEY_LEN>::random()?;
        let static_key = DecapsulationKey::generate()?;
        let now = now_ms();
        let tx = self.db.transaction()?;
        for table in ACCOUNT_TABLES {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        tx.execute(
            "INSERT INTO account (id, server, name, identity_seed, token, delivery_key, signed_in_at)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                session.server,
                session.name,
                &session.identity.seed().expose()[..],
                &session.token.expose()[..],
                &delivery_key.expose()[..],
                now
            ],
        )?;
        tx.execute(
            "INSERT INTO static_keys (version, seed, created_at) VALUES (0, ?1, ?2)",
            params![&static_key.seed().expose()[..], now],
        )?;
        tx.commit()?;
        self.own = Some(Own {
            session,
            delivery_key,
            static_keys: vec![(0, static_key)],
        });
        self.publish(transport)
    }
}

fn load_own(db: &Connection) -> Result<Option<Own>, DeviceError> {
    let row = db
        .query_row(
            "SELECT server, name, identity_seed, token, delivery_key FROM account",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    Zeroizing::new(row.get::<_, Vec<u8>>(2)?),
                    Zeroizing::new(row.get::<_, Vec<u8>>(3)?),
                    Zeroizing::new(row.get::<_, Vec<u8>>(4)?),
                ))
            },
        )
        .optional()?;
    let Some((server, name, seed, token, delivery_key)) = row else {
        return Ok(None);
    };
    let mut static_keys = Vec::new();
    let mut statement = db.prepare("SELECT version, seed FROM static_keys ORDER BY version DESC")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, u32>(0)?, Zeroizing::new(row.get::<_, Vec<u8>>(1)?)))
    })?;
    for row in rows {
        let (version, seed) = row?;
        static_keys.push((version, DecapsulationKey::from_seed(SecretBytes::from_slice(&seed)?)?));
    }
    Ok(Some(Own {
        session: Session {
            server,
            name,
            identity: Identity::from_seed(SecretBytes::from_slice(&seed)?),
            token: SecretBytes::from_slice(&token)?,
        },
        delivery_key: SecretBytes::from_slice(&delivery_key)?,
        static_keys,
    }))
}

fn database_path(dir: &Path) -> PathBuf {
    dir.join(DATABASE_FILE)
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use airchat_protocol::account::{Answer, Failure, Request};

    use super::*;
    use crate::testing::{PASSWORD, SERVER, Server, TEST_PIN_PARAMS};

    fn device(dir: &tempfile::TempDir) -> (Device, Vec<u8>) {
        Device::create(dir.path(), b"123456", TEST_PIN_PARAMS).unwrap()
    }

    #[test]
    fn storage_opens_with_the_pin_only() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            Device::create(dir.path(), b"12345", TEST_PIN_PARAMS),
            Err(DeviceError::PinTooShort)
        ));
        let (_, record) = device(&dir);
        assert!(matches!(
            Device::create(dir.path(), b"123456", TEST_PIN_PARAMS),
            Err(DeviceError::AlreadyExists)
        ));
        assert!(matches!(
            Device::unlock(dir.path(), &record, b"654321"),
            Err(DeviceError::Vault(VaultError::WrongCredential))
        ));
        assert!(
            Device::unlock(dir.path(), &record, b"123456")
                .unwrap()
                .address()
                .is_none()
        );
    }

    #[test]
    fn registering_keeps_the_account_and_publishes_its_keys() {
        let server = Server::new();
        let dir = tempfile::tempdir().unwrap();
        let (mut device, record) = device(&dir);
        device.register(&server, SERVER, "Ayla", PASSWORD).unwrap();
        assert_eq!(device.address().unwrap(), "ayla@chat.example.org");
        match server.ask(Request::Lookup { name: "ayla".into() }) {
            Answer::Keys { identity, static_key } => {
                assert_eq!(identity, device.own().unwrap().session.identity.public());
                assert_eq!(static_key.version, 0);
            }
            other => panic!("{other:?}"),
        }
        drop(device);
        // Kept across unlocks.
        let mut device = Device::unlock(dir.path(), &record, b"123456").unwrap();
        assert_eq!(device.address().unwrap(), "ayla@chat.example.org");
        assert!(matches!(
            device.register(&server, SERVER, "berk", PASSWORD),
            Err(DeviceError::SignedIn)
        ));
        device.sign_out(&server).unwrap();
        assert!(device.address().is_none());
        drop(device);
        assert!(
            Device::unlock(dir.path(), &record, b"123456")
                .unwrap()
                .address()
                .is_none()
        );
    }

    #[test]
    fn signing_in_on_another_device_takes_the_account() {
        let server = Server::new();
        let (first_dir, second_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (mut first, _) = device(&first_dir);
        first.register(&server, SERVER, "ayla", PASSWORD).unwrap();
        let (mut second, _) = device(&second_dir);
        assert!(second.sign_in(&server, SERVER, "ayla", PASSWORD).unwrap());
        match server.ask(Request::Lookup { name: "ayla".into() }) {
            Answer::Keys { identity, .. } => assert_eq!(identity, second.own().unwrap().session.identity.public()),
            other => panic!("{other:?}"),
        }
        // The first device's session is gone; signing out still forgets it here.
        assert!(matches!(
            first.own().unwrap().session.act(&server, Action::SignOut),
            Err(ClientError::SessionRefused)
        ));
        first.sign_out(&server).unwrap();
        assert!(first.address().is_none());
        assert!(matches!(
            server.ask(Request::Lookup { name: "nobody".into() }),
            Answer::Failure {
                failure: Failure::Refused,
                ..
            }
        ));
    }

    /// Requirement S-2: the account's secrets and even its name are never on disk in clear.
    #[test]
    fn nothing_of_the_account_is_on_disk_in_clear() {
        let server = Server::new();
        let dir = tempfile::tempdir().unwrap();
        let (mut device, _) = device(&dir);
        device.register(&server, SERVER, "aylacanary", PASSWORD).unwrap();
        let own = device.own().unwrap();
        let secrets: Vec<Vec<u8>> = vec![
            b"aylacanary".to_vec(),
            own.session.identity.seed().expose().to_vec(),
            own.session.token.expose().to_vec(),
            own.delivery_key.expose().to_vec(),
            own.static_keys[0].1.seed().expose().to_vec(),
        ];
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            for secret in &secrets {
                assert!(!bytes.windows(secret.len()).any(|w| w == &secret[..]));
            }
        }
    }
}
