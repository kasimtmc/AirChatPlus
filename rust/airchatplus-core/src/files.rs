//! Files at the server (protocol §18): a file's content is sealed under a key of its own and
//! uploaded once to our server, which keeps it until every recipient took it, at most 7 days. Each
//! recipient gets, in a message of its own, where it waits, its key and a download token.
//!
//! Uploads and downloads are large, so the core only prepares and finishes them: the platform asks
//! for the next job ([`Device::next_upload`], [`Device::next_download`]), carries its request to the
//! server's files endpoint without holding the device, and hands back the answer
//! ([`Device::uploaded`], [`Device::downloaded`]). Files of a conversation of two are kept under
//! their message's row, files of a group under the group message's row negated.

use airchat_protocol::{
    account::{Action, Answer},
    chat::{ChatMessage, FileMeta, MESSAGE_ID_LEN},
    crypto::{SecretBytes, hash::sha256, random},
    drop::{self, Drop, FileAnswer, FileRequest},
    group::Content,
    identity::PublicIdentity,
};
use airchat_storage::files::CHUNK_LEN;
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::{
    account::{ClientError, Transport},
    device::{Device, DeviceError, now_ms},
    groups::{GroupMessageRow, GroupRow, array},
    mailbox::{ContactId, Event, MessageRow},
    transfer::MAX_FILE_BYTES,
};

/// What is not uploaded or downloaded within this long is not going to be (§18.2).
const KEEP_MS: i64 = drop::KEEP_DAYS * 86_400_000;

/// An upload to carry: send `request` to the server's files endpoint, then hand the answer to
/// [`Device::uploaded`].
#[derive(Debug, Clone)]
pub struct UploadJob {
    pub upload: i64,
    pub request: Vec<u8>,
}

/// A download to carry: send `request` to the server's files endpoint, then hand the answer to
/// [`Device::downloaded`].
#[derive(Debug, Clone)]
pub struct DownloadJob {
    pub download: i64,
    pub request: Vec<u8>,
}

/// Bytes read from the database that are secret.
type Secret = Zeroizing<Vec<u8>>;
/// An upload's room at the server: the file id and the upload token.
type Stored = (Vec<u8>, Secret);
/// An upload: its message or group message, the contact, the file id at the server, the key.
type UploadRow = (
    Option<MessageRow>,
    Option<GroupMessageRow>,
    Option<ContactId>,
    Vec<u8>,
    Secret,
);
/// A download: its message or group message, the file id at the server, the token, the key.
type DownloadRow = (Option<MessageRow>, Option<GroupMessageRow>, Vec<u8>, Secret, Secret);

/// Whose file: a message of a conversation of two, or of a group.
#[derive(Clone, Copy)]
pub(crate) enum Owner {
    Contact(MessageRow),
    Group(GroupMessageRow),
}

/// A file as its upload or download needs it.
struct File {
    message_id: [u8; MESSAGE_ID_LEN],
    size: u64,
    sha256: Vec<u8>,
}

impl Owner {
    /// Where its content is kept in the file store.
    fn key(self) -> i64 {
        match self {
            Self::Contact(row) => row,
            Self::Group(row) => -row,
        }
    }

    fn table(self) -> &'static str {
        match self {
            Self::Contact(_) => "messages",
            Self::Group(_) => "group_messages",
        }
    }

    fn row(self) -> i64 {
        match self {
            Self::Contact(row) | Self::Group(row) => row,
        }
    }
}

impl Device {
    /// Sends a file to a contact (at most 64 MiB): offered in mail now, its content uploaded once
    /// and taken from the server (§18).
    pub fn send_file(
        &mut self,
        transport: &dyn Transport,
        contact: ContactId,
        bytes: &[u8],
        mime: &str,
        name: &str,
    ) -> Result<MessageRow, DeviceError> {
        let identity: Vec<u8> = self
            .db
            .query_row(
                "SELECT identity FROM contacts WHERE id = ?1 AND blocked = 0",
                [contact],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(DeviceError::NoSuch)?;
        let message_id = random::array::<MESSAGE_ID_LEN>()?;
        let now = now_ms();
        let meta = meta_of(bytes, mime, name)?;
        let offer = ChatMessage::FileOffer {
            id: message_id,
            sent_at_ms: u64::try_from(now).unwrap_or(0),
            meta: meta.clone(),
        };
        // Checks what the offer carries before anything is kept.
        offer.encode().map_err(|_| DeviceError::InvalidMessage)?;
        self.db.execute(
            "INSERT INTO messages (contact, message_id, outgoing, text, sent_at, stored_at, file_size, file_sha256, mime,
                                   file_name, stored)
             VALUES (?1, ?2, 1, '', ?3, ?3, ?4, ?5, ?6, ?7, ?4)",
            params![
                contact,
                &message_id[..],
                now,
                meta.size as i64,
                &meta.sha256[..],
                meta.mime,
                meta.name
            ],
        )?;
        let row = self.db.last_insert_rowid();
        self.keep_content(Owner::Contact(row), bytes)?;
        self.plan_upload(Owner::Contact(row), Some(contact), &[array(&identity)?])?;
        self.queue(contact, &offer)?;
        let _ = self.flush(transport);
        Ok(row)
    }

    /// A contact's file, once here whole (ours, always).
    pub fn read_file(&self, message: MessageRow) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        self.read_content(Owner::Contact(message))
    }

    /// The next upload to carry, its room at the server asked for first: `None` when nothing waits.
    pub fn next_upload(&mut self, transport: &dyn Transport) -> Result<Option<UploadJob>, DeviceError> {
        self.expire_transfers(now_ms())?;
        loop {
            let next: Option<(i64, Option<MessageRow>, Option<GroupMessageRow>)> = self
                .db
                .query_row(
                    "SELECT id, message, group_message FROM uploads ORDER BY id LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            let Some((upload, message, group_message)) = next else {
                return Ok(None);
            };
            let owner = match (message, group_message) {
                (Some(row), _) => Owner::Contact(row),
                (_, Some(row)) => Owner::Group(row),
                _ => return Err(DeviceError::NoSuch),
            };
            let file = self.file(owner)?;
            let stored: Option<Stored> =
                self.db
                    .query_row("SELECT file, upload FROM uploads WHERE id = ?1", [upload], |row| {
                        Ok(
                            match (row.get::<_, Option<Vec<u8>>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?) {
                                (Some(file), Some(token)) => Some((file, Zeroizing::new(token))),
                                _ => None,
                            },
                        )
                    })?;
            let (server_file, upload_token) = match stored {
                Some(stored) => stored,
                None => match self.reserve(upload, &file, transport)? {
                    Some(stored) => stored,
                    // Refused (over the limits): it will not go.
                    None => {
                        self.fail(owner)?;
                        self.db.execute("DELETE FROM uploads WHERE id = ?1", [upload])?;
                        continue;
                    }
                },
            };
            let key: Zeroizing<Vec<u8>> = Zeroizing::new(self.db.query_row(
                "SELECT key FROM uploads WHERE id = ?1",
                [upload],
                |row| row.get(0),
            )?);
            let plain = self.read_content(owner)?;
            let content = drop::seal(&SecretBytes::from_slice(&key)?, &file.message_id, &plain)
                .map_err(|_| DeviceError::InvalidMessage)?;
            let request = FileRequest::Upload {
                file: array(&server_file)?,
                upload: Zeroizing::new(array(&upload_token)?),
                content,
            };
            return Ok(Some(UploadJob {
                upload,
                request: request.encode(),
            }));
        }
    }

    /// The server's answer to an upload: once stored, every recipient is told where its file
    /// waits (§18.3).
    pub fn uploaded(&mut self, transport: &dyn Transport, upload: i64, answer: &[u8]) -> Result<(), DeviceError> {
        match FileAnswer::decode(answer) {
            Ok(FileAnswer::Done) => {}
            // The room is gone (it waited too long): ask for another.
            Ok(FileAnswer::Failure(_)) => {
                self.db
                    .execute("UPDATE uploads SET file = NULL, upload = NULL WHERE id = ?1", [upload])?;
                return Ok(());
            }
            _ => return Err(ClientError::Protocol.into()),
        }
        let (message, group_message, contact, server_file, key): UploadRow = self.db.query_row(
            "SELECT message, group_message, contact, file, key FROM uploads WHERE id = ?1",
            [upload],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    Zeroizing::new(row.get(4)?),
                ))
            },
        )?;
        let owner = match (message, group_message) {
            (Some(row), _) => Owner::Contact(row),
            (_, Some(row)) => Owner::Group(row),
            _ => return Err(DeviceError::NoSuch),
        };
        let file = self.file(owner)?;
        let tokens: Vec<(Vec<u8>, Zeroizing<Vec<u8>>)> = {
            let mut statement = self
                .db
                .prepare("SELECT member, token FROM upload_tokens WHERE upload = ?1")?;
            statement
                .query_map([upload], |row| Ok((row.get(0)?, Zeroizing::new(row.get(1)?))))?
                .collect::<Result<_, _>>()?
        };
        let server = self.own()?.session.server.clone();
        for (member, token) in tokens {
            let drop = Drop {
                reference: file.message_id,
                server: server.clone(),
                file: array(&server_file)?,
                token: Zeroizing::new(array(&token)?),
                key: Zeroizing::new(array(&key)?),
            };
            match owner {
                Owner::Contact(_) => {
                    if let Some(contact) = contact {
                        self.queue(contact, &ChatMessage::FileDrop(drop))?;
                    }
                }
                Owner::Group(row) => {
                    let group: GroupRow =
                        self.db
                            .query_row("SELECT group_row FROM group_messages WHERE id = ?1", [row], |row| {
                                row.get(0)
                            })?;
                    if let Ok(newest) = self.newest_epoch(group) {
                        let member = PublicIdentity::from_bytes(array(&member)?);
                        self.send_content(group, &newest, &Content::FileDrop(drop), Some(member))?;
                    }
                }
            }
        }
        self.db.execute("DELETE FROM uploads WHERE id = ?1", [upload])?;
        let _ = self.flush(transport);
        Ok(())
    }

    /// The next download to carry: `None` when nothing waits.
    pub fn next_download(&mut self) -> Result<Option<DownloadJob>, DeviceError> {
        self.expire_transfers(now_ms())?;
        let own_server = self.own()?.session.server.clone();
        let next: Option<(i64, String, Vec<u8>, Secret)> = self
            .db
            .query_row(
                "SELECT id, server, file, token FROM downloads WHERE server = ?1 ORDER BY id LIMIT 1",
                [own_server],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, Zeroizing::new(row.get(3)?))),
            )
            .optional()?;
        let Some((download, _, file, token)) = next else {
            return Ok(None);
        };
        let request = FileRequest::Download {
            file: array(&file)?,
            token: Zeroizing::new(array(&token)?),
        };
        Ok(Some(DownloadJob {
            download,
            request: request.encode(),
        }))
    }

    /// The server's answer to a download: the file opened, checked and kept, the server told it
    /// was taken (§18.4).
    pub fn downloaded(
        &mut self,
        transport: &dyn Transport,
        download: i64,
        answer: &[u8],
    ) -> Result<Vec<Event>, DeviceError> {
        let row: Option<DownloadRow> = self
            .db
            .query_row(
                "SELECT message, group_message, file, token, key FROM downloads WHERE id = ?1",
                [download],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        Zeroizing::new(row.get(3)?),
                        Zeroizing::new(row.get(4)?),
                    ))
                },
            )
            .optional()?;
        let Some((message, group_message, server_file, token, key)) = row else {
            return Ok(Vec::new());
        };
        let owner = match (message, group_message) {
            (Some(row), _) => Owner::Contact(row),
            (_, Some(row)) => Owner::Group(row),
            _ => return Err(DeviceError::NoSuch),
        };
        let content = match FileAnswer::decode(answer) {
            Ok(FileAnswer::Content(content)) => content,
            // Gone: taken by the 7 days.
            Ok(FileAnswer::Failure(_)) => {
                self.db.execute("DELETE FROM downloads WHERE id = ?1", [download])?;
                self.fail(owner)?;
                return Ok(Vec::new());
            }
            _ => return Err(ClientError::Protocol.into()),
        };
        let file = self.file(owner)?;
        let opened = drop::open(&SecretBytes::from_slice(&key)?, &file.message_id, file.size, &content)
            .ok()
            .filter(|plain| sha256(&[&plain[..]])[..] == file.sha256[..]);
        let mut events = Vec::new();
        match opened {
            Some(plain) => {
                self.keep_content(owner, &plain)?;
                match owner {
                    Owner::Contact(row) => {
                        let contact: ContactId =
                            self.db
                                .query_row("SELECT contact FROM messages WHERE id = ?1", [row], |row| row.get(0))?;
                        // The sender shows it as delivered (§18.4).
                        self.queue(contact, &ChatMessage::Ack { id: file.message_id })?;
                        events.push(Event::FileReceived { contact, message: row });
                    }
                    Owner::Group(row) => {
                        let group: GroupRow =
                            self.db
                                .query_row("SELECT group_row FROM group_messages WHERE id = ?1", [row], |row| {
                                    row.get(0)
                                })?;
                        events.push(Event::GroupFileReceived { group, message: row });
                    }
                }
            }
            // Nothing better will come.
            None => self.fail(owner)?,
        }
        self.db.execute("DELETE FROM downloads WHERE id = ?1", [download])?;
        // Taken either way, so the server can delete it; best effort.
        let taken = FileRequest::Taken {
            file: array(&server_file)?,
            token: Zeroizing::new(array(&token)?),
        };
        let _ = transport.files(&taken.encode());
        let _ = self.flush(transport);
        Ok(events)
    }

    /// Carries every upload and download now, through `transport`: what the platform does with the
    /// jobs, in one go (for tests, and platforms without a worker of their own).
    pub fn transfer_files(&mut self, transport: &dyn Transport) -> Result<Vec<Event>, DeviceError> {
        let mut events = Vec::new();
        while let Some(job) = self.next_upload(transport)? {
            let answer = transport.files(&job.request).map_err(|_| ClientError::Unreachable)?;
            self.uploaded(transport, job.upload, &answer)?;
        }
        while let Some(job) = self.next_download()? {
            let answer = transport.files(&job.request).map_err(|_| ClientError::Unreachable)?;
            events.extend(self.downloaded(transport, job.download, &answer)?);
        }
        Ok(events)
    }

    /// A file offer from a contact, in mail; its content comes with the drop.
    pub(crate) fn take_offer(
        &mut self,
        contact: ContactId,
        id: [u8; MESSAGE_ID_LEN],
        sent_at: u64,
        meta: &FileMeta,
    ) -> Result<Option<MessageRow>, DeviceError> {
        let inserted = self.db.execute(
            "INSERT OR IGNORE INTO messages (contact, message_id, outgoing, text, sent_at, stored_at, file_size, file_sha256,
                                             mime, file_name)
             VALUES (?1, ?2, 0, '', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                contact,
                &id[..],
                i64::try_from(sent_at).unwrap_or(0),
                now_ms(),
                meta.size as i64,
                &meta.sha256[..],
                meta.mime,
                meta.name
            ],
        )?;
        Ok((inserted > 0).then(|| self.db.last_insert_rowid()))
    }

    /// Where a contact's file waits (§18.3): kept to be downloaded.
    pub(crate) fn take_drop(&mut self, contact: ContactId, drop: &Drop) -> Result<Vec<Event>, DeviceError> {
        let row: Option<MessageRow> = self
            .db
            .query_row(
                "SELECT id FROM messages WHERE contact = ?1 AND outgoing = 0 AND message_id = ?2
                 AND file_size IS NOT NULL AND stored < file_size",
                params![contact, &drop.reference[..]],
                |row| row.get(0),
            )
            .optional()?;
        match row {
            Some(row) => self.keep_download(Owner::Contact(row), drop),
            None => Ok(Vec::new()),
        }
    }

    /// Kept to be uploaded: one token for each recipient, by identity.
    pub(crate) fn plan_upload(
        &mut self,
        owner: Owner,
        contact: Option<ContactId>,
        recipients: &[[u8; 32]],
    ) -> Result<(), DeviceError> {
        let key = SecretBytes::<32>::random()?;
        let (message, group_message) = match owner {
            Owner::Contact(row) => (Some(row), None),
            Owner::Group(row) => (None, Some(row)),
        };
        self.db.execute(
            "INSERT INTO uploads (message, group_message, contact, key, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![message, group_message, contact, &key.expose()[..], now_ms()],
        )?;
        let upload = self.db.last_insert_rowid();
        for recipient in recipients {
            let token = random::array::<32>()?;
            self.db.execute(
                "INSERT INTO upload_tokens (upload, member, token) VALUES (?1, ?2, ?3)",
                params![upload, &recipient[..], &token[..]],
            )?;
        }
        Ok(())
    }

    pub(crate) fn keep_download(&mut self, owner: Owner, drop: &Drop) -> Result<Vec<Event>, DeviceError> {
        let (message, group_message) = match owner {
            Owner::Contact(row) => (Some(row), None),
            Owner::Group(row) => (None, Some(row)),
        };
        self.db.execute(
            "INSERT INTO downloads (message, group_message, server, file, token, key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                message,
                group_message,
                drop.server,
                &drop.file[..],
                &drop.token[..],
                &drop.key[..],
                now_ms()
            ],
        )?;
        Ok(vec![Event::FilesWaiting])
    }

    /// Keeps a file's content, encrypted at rest, and notes it whole.
    pub(crate) fn keep_content(&mut self, owner: Owner, bytes: &[u8]) -> Result<(), DeviceError> {
        let mut stored = 0u64;
        for (index, chunk) in bytes.chunks(CHUNK_LEN).enumerate() {
            self.files.write_chunk(owner.key(), stored, index as u64, chunk)?;
            stored += chunk.len() as u64;
        }
        if stored > 0 {
            self.files.sync(owner.key())?;
        }
        self.db.execute(
            &format!("UPDATE {} SET stored = ?2 WHERE id = ?1", owner.table()),
            params![owner.row(), stored as i64],
        )?;
        Ok(())
    }

    pub(crate) fn read_content(&self, owner: Owner) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        let (size, stored): (i64, i64) = self.db.query_row(
            &format!(
                "SELECT file_size, stored FROM {} WHERE id = ?1 AND file_size IS NOT NULL",
                owner.table()
            ),
            [owner.row()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if stored < size {
            return Err(DeviceError::NoSuch);
        }
        let length = usize::try_from(size).map_err(|_| DeviceError::NoSuch)?;
        Ok(self.files.read(owner.key(), size.unsigned_abs(), 0, length)?)
    }

    /// Room at the server for an upload (§18.2): `None` if the server refuses it.
    fn reserve(&mut self, upload: i64, file: &File, transport: &dyn Transport) -> Result<Option<Stored>, DeviceError> {
        let tokens: Vec<Zeroizing<Vec<u8>>> = {
            let mut statement = self.db.prepare("SELECT token FROM upload_tokens WHERE upload = ?1")?;
            statement
                .query_map([upload], |row| Ok(Zeroizing::new(row.get(0)?)))?
                .collect::<Result<_, _>>()?
        };
        let tokens = tokens
            .iter()
            .map(|token| array::<32>(token).map(|token| drop::token_hash(&token)))
            .collect::<Result<Vec<_>, _>>()?;
        let length = u32::try_from(drop::sealed_len(file.size)).map_err(|_| DeviceError::InvalidMessage)?;
        let answer = self
            .own()?
            .session
            .act_for(transport, Action::StoreFile { length, tokens });
        match answer {
            Ok(Answer::FileStored { file, upload: token }) => {
                self.db.execute(
                    "UPDATE uploads SET file = ?2, upload = ?3 WHERE id = ?1",
                    params![upload, &file[..], &token.expose()[..]],
                )?;
                Ok(Some((file.to_vec(), Zeroizing::new(token.expose().to_vec()))))
            }
            Err(ClientError::Refused) => Ok(None),
            Ok(_) => Err(ClientError::Protocol.into()),
            Err(error) => Err(error.into()),
        }
    }

    /// Uploads and downloads past the 7 days will not happen: their files show as not delivered.
    fn expire_transfers(&mut self, now: i64) -> Result<(), DeviceError> {
        for table in ["uploads", "downloads"] {
            let gone: Vec<(i64, Option<MessageRow>, Option<GroupMessageRow>)> = {
                let mut statement = self.db.prepare(&format!(
                    "SELECT id, message, group_message FROM {table} WHERE created_at < ?1"
                ))?;
                statement
                    .query_map([now - KEEP_MS], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<Result<_, _>>()?
            };
            for (id, message, group_message) in gone {
                match (message, group_message) {
                    (Some(row), _) => self.fail(Owner::Contact(row))?,
                    (_, Some(row)) => self.fail(Owner::Group(row))?,
                    _ => {}
                }
                self.db.execute(&format!("DELETE FROM {table} WHERE id = ?1"), [id])?;
            }
        }
        Ok(())
    }

    fn fail(&mut self, owner: Owner) -> Result<(), DeviceError> {
        self.db.execute(
            &format!("UPDATE {} SET failed = 1 WHERE id = ?1", owner.table()),
            [owner.row()],
        )?;
        Ok(())
    }

    fn file(&self, owner: Owner) -> Result<File, DeviceError> {
        let (message_id, size, sha256): (Vec<u8>, i64, Vec<u8>) = self.db.query_row(
            &format!(
                "SELECT message_id, file_size, file_sha256 FROM {} WHERE id = ?1 AND file_size IS NOT NULL",
                owner.table()
            ),
            [owner.row()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok(File {
            message_id: array(&message_id)?,
            size: size.unsigned_abs(),
            sha256,
        })
    }
}

/// A file's description, as its offer carries it.
pub(crate) fn meta_of(bytes: &[u8], mime: &str, name: &str) -> Result<FileMeta, DeviceError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(DeviceError::InvalidMessage);
    }
    Ok(FileMeta {
        name: name.into(),
        mime: mime.into(),
        size: bytes.len() as u64,
        sha256: sha256(&[bytes]),
        thumbnail: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        groups::tests::{group_of_three, settle},
        mailbox::tests::{connect, pair},
        testing::{Server, TODAY},
    };

    fn in_server(server: &Server, needle: &[u8]) -> bool {
        server
            .service
            .borrow()
            .store_dump()
            .iter()
            .any(|value| value.windows(needle.len()).any(|w| w == needle))
    }

    #[test]
    fn a_file_waits_at_the_server_sealed_until_taken() {
        let server = Server::new();
        let ((dir_a, mut ayla), (dir_b, mut berk), to_berk, to_ayla) = pair(&server);
        let bytes: Vec<u8> = (0..150_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let sent = ayla
            .send_file(&server, to_berk, &bytes, "application/pdf", "GIZLI-DOSYA.pdf")
            .unwrap();
        // The offer comes first; the content once uploaded.
        connect(&server, &mut berk);
        let offered = berk.messages(to_ayla).unwrap()[0].clone();
        assert_eq!(offered.file.as_ref().unwrap().name, "GIZLI-DOSYA.pdf");
        assert!(berk.read_file(offered.id).is_err());
        ayla.transfer_files(&server).unwrap();
        let probe = &bytes[70_000..70_064];
        assert!(!in_server(&server, probe), "sealed at the server");
        assert!(!in_server(&server, b"GIZLI-DOSYA"));
        assert!(connect(&server, &mut berk).contains(&Event::FilesWaiting));
        let events = berk.transfer_files(&server).unwrap();
        assert_eq!(
            events,
            [Event::FileReceived {
                contact: to_ayla,
                message: offered.id
            }]
        );
        assert_eq!(&berk.read_file(offered.id).unwrap()[..], &bytes[..]);
        // Taken by its one recipient, the file is gone from the server.
        assert_eq!(server.service.borrow().files_waiting("ayla"), 0);
        assert!(connect(&server, &mut ayla).contains(&Event::MessageDelivered {
            contact: to_berk,
            message: sent
        }));
        for dir in [&dir_a, &dir_b] {
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    let content = std::fs::read(&path).unwrap();
                    assert!(!content.windows(64).any(|w| w == probe), "{path:?}");
                }
            }
        }
    }

    #[test]
    fn a_talks_voice_message_goes_a_quarter_hour_after_it_was_first_played() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        let ogg = vec![0x4f; 3000];
        let talk = ayla
            .send_file(&server, to_berk, &ogg, crate::talks::TALK_VOICE_MIME, "voice.ogg")
            .unwrap();
        // An ordinary audio file, for comparison: it stays.
        ayla.send_file(&server, to_berk, &ogg, "audio/ogg", "song.ogg").unwrap();
        ayla.transfer_files(&server).unwrap();
        connect(&server, &mut berk);
        berk.transfer_files(&server).unwrap();
        let received = berk.messages(to_ayla).unwrap();
        let (voice, song) = (received[0].id, received[1].id);
        let now = now_ms();
        assert!(!berk.expire_voice_at(now + 3_600_000).unwrap(), "not played yet: kept");
        berk.voice_played(voice).unwrap();
        berk.voice_played(song).unwrap();
        ayla.voice_played(talk).unwrap();
        assert!(!berk.expire_voice_at(now_ms() + 14 * 60_000).unwrap());
        assert!(berk.expire_voice_at(now_ms() + 15 * 60_000).unwrap());
        let after = berk.messages(to_ayla).unwrap();
        assert!(after[0].expired && berk.read_file(voice).is_err());
        assert!(!after[1].expired && berk.read_file(song).is_ok());
        // The talker keeps its own copy.
        assert!(!ayla.expire_voice_at(now_ms() + 3_600_000).unwrap());
        assert!(ayla.read_file(talk).is_ok());
    }

    #[test]
    fn a_group_file_is_uploaded_once_and_taken_by_every_member() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        let bytes = vec![0x5c; 200_000];
        berk.send_group_file(&server, g_b, &bytes, "image/png", "kamp.png")
            .unwrap();
        berk.transfer_files(&server).unwrap();
        assert!(server.service.borrow().files_waiting("berk") > 0);
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        let row = |device: &Device, group| {
            device
                .group_messages(group)
                .unwrap()
                .into_iter()
                .find(|m| m.file.is_some())
                .unwrap()
                .id
        };
        let (in_ayla, in_cem) = (row(&ayla, g_a), row(&cem, g_c));
        assert_eq!(
            ayla.transfer_files(&server).unwrap(),
            [Event::GroupFileReceived {
                group: g_a,
                message: in_ayla
            }]
        );
        cem.transfer_files(&server).unwrap();
        assert_eq!(&ayla.read_group_file(in_ayla).unwrap()[..], &bytes[..]);
        assert_eq!(&cem.read_group_file(in_cem).unwrap()[..], &bytes[..]);
        assert_eq!(server.service.borrow().files_waiting("berk"), 0);
    }

    #[test]
    fn a_file_not_taken_in_seven_days_is_gone() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        ayla.send_file(&server, to_berk, b"bir hafta", "text/plain", "not.txt")
            .unwrap();
        ayla.transfer_files(&server).unwrap();
        connect(&server, &mut berk);
        server.service.borrow().expire(TODAY + 8).unwrap();
        assert!(berk.transfer_files(&server).unwrap().is_empty());
        let shown = &berk.messages(to_ayla).unwrap()[0];
        assert!(shown.failed && shown.file.as_ref().unwrap().stored == 0);
    }

    #[test]
    fn a_group_file_gone_shows_as_no_longer_available() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, _], _) = group_of_three(&server);
        berk.send_group_file(&server, g_b, b"kamp listesi", "text/plain", "liste.txt")
            .unwrap();
        berk.transfer_files(&server).unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        server.service.borrow().expire(TODAY + 8).unwrap();
        assert!(ayla.transfer_files(&server).unwrap().is_empty());
        let shown = ayla
            .group_messages(g_a)
            .unwrap()
            .into_iter()
            .find(|m| m.file.is_some())
            .unwrap();
        assert!(shown.failed);
    }
}
