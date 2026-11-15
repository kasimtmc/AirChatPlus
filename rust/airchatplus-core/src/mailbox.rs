//! Contacts and mail (protocol §14): asking to become someone's contact, answering requests, the
//! frames of the mailbox connection, texts and their acknowledgements, and one-time prekeys.
//!
//! The platform carries bytes: deposits and lookups through the [`Transport`], and the mailbox
//! connection's frames through [`Device::on_frame`]. What must reach a contact but cannot yet waits
//! in the encrypted outbox until [`Device::flush`].

use airchat_protocol::{
    account::{Action, Answer, Authorized, Failure, Request, check_name, check_server},
    chat::{ChatMessage, MAX_PREKEYS_PER_RECORD, MAX_PREKEYS_WANTED},
    crypto::{
        SecretBytes,
        kem::{DecapsulationKey, EncapsulationKey},
        random,
    },
    identity::PublicIdentity,
    mail::{
        self, Card, DeviceFrame, IncomingRequest, Pair, Peer, PendingRequest, STATIC_KEY, ServerFrame, SignedStaticKey,
    },
};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::{
    account::{ClientError, Transport, exchange},
    device::{Device, DeviceError, now_ms},
    groups::{GroupMessageRow, GroupRow},
};

pub type ContactId = i64;
pub type RequestId = i64;
pub type MessageRow = i64;

/// Prekeys of a contact's a device keeps at most, and how many of its own it hands one contact
/// that it has not seen used (§10.7, §14.7).
const MAX_THEIR_PREKEYS: u32 = 48;
const MAX_OWN_PREKEYS: u32 = 64;
/// Fewer of a contact's unused prekeys than this, and the device asks for more (§14.7).
const PREKEYS_LOW: u32 = 8;
const DAY_MS: i64 = 86_400_000;
const MAX_TEXT: usize = 8192;

/// Something the user should see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    RequestReceived {
        request: RequestId,
        address: String,
    },
    ContactAdded {
        contact: ContactId,
        address: String,
    },
    MessageReceived {
        contact: ContactId,
        message: MessageRow,
    },
    MessageDelivered {
        contact: ContactId,
        message: MessageRow,
    },
    /// A file's content arrived whole over a relay (§15.3).
    FileReceived {
        contact: ContactId,
        message: MessageRow,
    },
    /// A relay room waits: the platform should open the rooms of [`Device::relays`].
    RelayWanted,
    /// A file waits to be downloaded: the platform should carry the transfers (§18).
    FilesWaiting,
    /// A call's news: ringing, answered, ended, audio and video to play (§8.5, §8.6).
    Call(airchat_media::Event),
    /// A contact called while this device could not ring (§17.1).
    CallMissed {
        contact: ContactId,
    },
    /// Our talk is heard live (§17.3): the contact's device joined its room.
    TalkLive {
        talk: [u8; 16],
    },
    /// A member calls a group (§17.2): ring.
    GroupCallRinging {
        group: GroupRow,
        call: [u8; 16],
        video: bool,
    },
    /// Who is in the group call now: each one's number in the call (the `from` of its audio and
    /// video), and address.
    GroupCallChanged {
        call: [u8; 16],
        members: Vec<(ContactId, String)>,
    },
    /// We were added to a group.
    GroupJoined {
        group: GroupRow,
    },
    /// A group's members or name changed.
    GroupChanged {
        group: GroupRow,
    },
    /// We were removed from a group, or it ended.
    GroupLeft {
        group: GroupRow,
    },
    /// A group file's content arrived whole (§16.4).
    GroupFileReceived {
        group: GroupRow,
        message: GroupMessageRow,
    },
    /// An admin deleted a group for everyone: its messages are gone.
    GroupDeleted {
        group: GroupRow,
    },
    GroupMessageReceived {
        group: GroupRow,
        message: GroupMessageRow,
    },
    /// Another member received one of our group messages.
    GroupMessageDelivered {
        group: GroupRow,
        message: GroupMessageRow,
    },
    /// The session ended (signed in elsewhere, or out): the device should sign out.
    SessionEnded,
}

/// What a frame of the mailbox connection leads to: a frame to send back, and events.
#[derive(Debug, Default)]
pub struct FrameOutcome {
    pub reply: Option<Vec<u8>>,
    pub events: Vec<Event>,
    /// The server refused the connection: close it.
    pub close: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub id: ContactId,
    pub address: String,
    pub added_at: i64,
    pub blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRequest {
    pub id: RequestId,
    pub address: String,
    pub received_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: MessageRow,
    pub contact: ContactId,
    pub outgoing: bool,
    pub text: String,
    pub sent_at: i64,
    pub stored_at: i64,
    /// For a file: its content went across whole.
    pub delivered: bool,
    pub file: Option<FileInfo>,
    /// A file not sent, or not received, within its window (§15.3).
    pub failed: bool,
    /// A talk's voice message whose content went, 15 minutes after it was first played (§17.3).
    pub expired: bool,
}

/// What a file message says of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// Bytes of it here so far.
    pub stored: u64,
}

/// A text not acknowledged yet: contact, message id, text, sent at, the prekey it takes.
type Unsent = (ContactId, Vec<u8>, String, i64, Option<u32>);

/// A contact as mail needs it.
struct Row {
    id: ContactId,
    blocked: bool,
    name: String,
    identity: PublicIdentity,
    psk: SecretBytes<32>,
    static_version: u32,
    static_key: EncapsulationKey,
    delivery_key: SecretBytes<32>,
}

impl Device {
    /// Asks `typed` (`name` or `name@server`) to become a contact (§14.2).
    pub fn add_contact(&mut self, transport: &dyn Transport, typed: &str) -> Result<(), DeviceError> {
        let own = self.own()?;
        let (server, name) = parse_address(typed, &own.session.server)?;
        if server != own.session.server {
            return Err(DeviceError::OtherServer);
        }
        if name == own.session.name {
            return Err(DeviceError::InvalidAddress);
        }
        if self.contact_by_address(&server, &name)?.is_some() {
            return Err(DeviceError::AlreadyContact);
        }
        let peer = lookup(transport, &server, &name)?;
        let (request, pending) = mail::request(&own.session.identity, &self.own_card()?, &peer)?;
        match exchange(
            transport,
            &Request::DepositRequest {
                name: name.clone(),
                request,
            },
        ) {
            Ok(Answer::Done) => {}
            Ok(_) => return Err(ClientError::Protocol.into()),
            Err(error) => return Err(error.into()),
        }
        self.db.execute(
            "INSERT OR REPLACE INTO sent_requests
                 (server, name, identity, static_version, static_key, static_signature, secret, transcript, sent_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                server,
                name,
                &peer.identity.as_bytes()[..],
                peer.static_key.version,
                &peer.static_key.key.as_bytes()[..],
                &peer.static_key.signature[..],
                &pending.secret.expose()[..],
                &pending.transcript[..],
                now_ms()
            ],
        )?;
        Ok(())
    }

    /// The first frame of a mailbox connection is the server's challenge; then mail and requests.
    pub fn on_frame(&mut self, transport: &dyn Transport, frame: &[u8]) -> Result<FrameOutcome, DeviceError> {
        let mut outcome = FrameOutcome::default();
        match ServerFrame::decode(frame).map_err(|_| ClientError::Protocol)? {
            ServerFrame::Challenge { nonce } => {
                let own = self.own()?;
                let session = &own.session;
                let authorized = Authorized::new(
                    &session.identity,
                    &session.server,
                    session.token.clone(),
                    nonce,
                    Action::OpenMailbox,
                )
                .map_err(ClientError::from)?;
                outcome.reply = Some(DeviceFrame::Authorized(Box::new(authorized)).encode());
            }
            ServerFrame::Done => {}
            ServerFrame::Failure { failure, .. } => {
                outcome.close = true;
                if failure == Failure::SessionRefused {
                    outcome.events.push(Event::SessionEnded);
                }
            }
            ServerFrame::Request { id, request } => {
                // A request that cannot be checked now (no lookup) is left for the next connection.
                match self.take_request(transport, &request) {
                    Ok(events) => outcome.events = events,
                    Err(DeviceError::Client(ClientError::Unreachable)) => return Ok(outcome),
                    Err(error) => return Err(error),
                }
                outcome.reply = Some(DeviceFrame::Taken { id }.encode());
            }
            ServerFrame::Mail { id, mail } => {
                outcome.events = self.take_mail(&mail)?;
                // A new epoch may open group mail that came before its update.
                if outcome
                    .events
                    .iter()
                    .any(|e| matches!(e, Event::GroupJoined { .. } | Event::GroupChanged { .. }))
                {
                    let more = self.retry_held_mail()?;
                    outcome.events.extend(more);
                }
                outcome.reply = Some(DeviceFrame::Taken { id }.encode());
                // A group joined or changed may have made a delivery key the server must know.
                let _ = self.publish(transport);
                let _ = self.flush(transport);
            }
        }
        Ok(outcome)
    }

    /// Accepts a request (§14.3): the requester becomes a contact.
    pub fn accept_request(&mut self, transport: &dyn Transport, id: RequestId) -> Result<ContactId, DeviceError> {
        let incoming = self.received_request(id)?.ok_or(DeviceError::NoSuch)?;
        let own = self.own()?;
        let newest = own.static_keys.first().map_or(0, |(version, _)| *version);
        let (accept, psk) = mail::accept(&own.session.identity, &self.own_card()?, &incoming)?;
        deposit(transport, &incoming.from.name, &incoming.from.delivery_key, accept)?;
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM received_requests WHERE id = ?1", [id])?;
        tx.execute(
            "DELETE FROM sent_requests WHERE server = ?1 AND name = ?2",
            params![incoming.from.server, incoming.from.name],
        )?;
        let contact = insert_contact(&tx, &incoming.from, &psk, newest)?;
        tx.commit()?;
        self.queue(contact, &ChatMessage::PrekeysWanted(MAX_PREKEYS_WANTED))?;
        let _ = self.flush(transport);
        Ok(contact)
    }

    /// Drops a request; its sender is not told (§14.2).
    pub fn decline_request(&mut self, id: RequestId) -> Result<(), DeviceError> {
        self.db.execute("DELETE FROM received_requests WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Sends a text: kept as sending until the contact acknowledges it, and sent again by
    /// [`Device::flush`] until then.
    pub fn send_text(
        &mut self,
        transport: &dyn Transport,
        contact: ContactId,
        text: &str,
    ) -> Result<MessageRow, DeviceError> {
        if text.is_empty() || text.len() > MAX_TEXT {
            return Err(DeviceError::InvalidMessage);
        }
        self.own()?;
        if self.contact(contact)?.ok_or(DeviceError::NoSuch)?.blocked {
            return Err(DeviceError::Blocked);
        }
        let message_id = random::array::<16>()?;
        let now = now_ms();
        let tx = self.db.transaction()?;
        // The oldest unused prekey, for good; resends use it again (§10.7).
        let prekey: Option<u32> = tx
            .query_row(
                "SELECT id FROM their_prekeys WHERE contact = ?1 AND id NOT IN
                     (SELECT prekey FROM messages WHERE contact = ?1 AND outgoing = 1 AND prekey IS NOT NULL)
                 ORDER BY received_at, id LIMIT 1",
                [contact],
                |row| row.get(0),
            )
            .optional()?;
        tx.execute(
            "INSERT INTO messages (contact, message_id, outgoing, text, sent_at, stored_at, prekey)
             VALUES (?1, ?2, 1, ?3, ?4, ?4, ?5)",
            params![contact, &message_id[..], text, now, prekey],
        )?;
        let row = tx.last_insert_rowid();
        tx.commit()?;
        self.ask_for_prekeys(contact)?;
        let _ = self.flush(transport);
        Ok(row)
    }

    /// Deposits what waits to be sent: the outbox, and texts not acknowledged yet. Stops at the
    /// first deposit that does not get through, which waits for the next flush.
    pub fn flush(&mut self, transport: &dyn Transport) -> Result<(), DeviceError> {
        self.own()?;
        let queued: Vec<(i64, ContactId, Zeroizing<Vec<u8>>)> = {
            let mut statement = self.db.prepare("SELECT id, contact, payload FROM outbox ORDER BY id")?;
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, Zeroizing::new(row.get(2)?))))?
                .collect::<Result<_, _>>()?
        };
        for (id, contact, payload) in queued {
            if let Some(row) = self.contact(contact)?
                && !row.blocked
            {
                self.seal_and_deposit(transport, &row, STATIC_KEY, None, &payload)?;
            }
            self.db.execute("DELETE FROM outbox WHERE id = ?1", [id])?;
        }
        let texts: Vec<Unsent> = {
            let mut statement = self.db.prepare(
                "SELECT contact, message_id, text, sent_at, prekey FROM messages
                 WHERE outgoing = 1 AND delivered = 0 AND file_size IS NULL ORDER BY id",
            )?;
            statement
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?))
                })?
                .collect::<Result<_, _>>()?
        };
        for (contact, message_id, text, sent_at, prekey) in texts {
            let Some(row) = self.contact(contact)?.filter(|row| !row.blocked) else {
                continue;
            };
            let payload = Zeroizing::new(
                ChatMessage::Text {
                    id: message_id.try_into().map_err(|_| DeviceError::NoSuch)?,
                    sent_at_ms: u64::try_from(sent_at).unwrap_or(0),
                    text,
                }
                .encode()
                .map_err(|_| DeviceError::InvalidMessage)?,
            );
            let prekey_key = match prekey {
                Some(id) => self
                    .db
                    .query_row(
                        "SELECT key FROM their_prekeys WHERE contact = ?1 AND id = ?2",
                        params![contact, id],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .optional()?
                    .and_then(|key| EncapsulationKey::from_bytes(&key).ok()),
                None => None,
            };
            match (prekey, prekey_key) {
                (Some(id), Some(key)) => self.seal_and_deposit(transport, &row, id, Some(&key), &payload)?,
                _ => self.seal_and_deposit(transport, &row, STATIC_KEY, None, &payload)?,
            }
        }
        self.flush_groups(transport)
    }

    /// Blocks a contact (C-4): a new delivery key, set at the server at once and mailed to every
    /// other contact, so the blocked one can no longer leave mail; what it still sends is dropped.
    pub fn block(&mut self, transport: &dyn Transport, contact: ContactId) -> Result<(), DeviceError> {
        self.own()?;
        self.contact(contact)?.ok_or(DeviceError::NoSuch)?;
        let delivery_key = SecretBytes::<32>::random()?;
        let tx = self.db.transaction()?;
        tx.execute("UPDATE contacts SET blocked = 1 WHERE id = ?1", [contact])?;
        // Nothing more goes to it. Prekeys stay: texts sealed to them open once it is taken back.
        tx.execute("DELETE FROM outbox WHERE contact = ?1", [contact])?;
        tx.execute(
            "UPDATE account SET delivery_key = ?1, delivery_key_published = 0",
            [&delivery_key.expose()[..]],
        )?;
        tx.commit()?;
        if let Some(own) = self.own.as_mut() {
            own.delivery_key = delivery_key.clone();
        }
        let others: Vec<ContactId> = {
            let mut statement = self.db.prepare("SELECT id FROM contacts WHERE blocked = 0")?;
            statement.query_map([], |row| row.get(0))?.collect::<Result<_, _>>()?
        };
        for other in others {
            self.queue(other, &ChatMessage::DeliveryKey(Zeroizing::new(*delivery_key.expose())))?;
        }
        // Best effort: what does not get through now goes at the next connection.
        let _ = self.publish(transport);
        let _ = self.flush(transport);
        Ok(())
    }

    /// Takes a blocked contact back: it gets the current delivery key, and its mail is read again.
    pub fn unblock(&mut self, transport: &dyn Transport, contact: ContactId) -> Result<(), DeviceError> {
        let own = self.own()?;
        let delivery_key = Zeroizing::new(*own.delivery_key.expose());
        let updated = self
            .db
            .execute("UPDATE contacts SET blocked = 0 WHERE id = ?1", [contact])?;
        if updated == 0 {
            return Err(DeviceError::NoSuch);
        }
        self.queue(contact, &ChatMessage::DeliveryKey(delivery_key))?;
        let _ = self.flush(transport);
        Ok(())
    }

    pub fn contacts(&self) -> Result<Vec<Contact>, DeviceError> {
        let mut statement = self
            .db
            .prepare("SELECT id, name, server, added_at, blocked FROM contacts ORDER BY name, server")?;
        Ok(statement
            .query_map([], |row| {
                Ok(Contact {
                    id: row.get(0)?,
                    address: format!("{}@{}", row.get::<_, String>(1)?, row.get::<_, String>(2)?),
                    added_at: row.get(3)?,
                    blocked: row.get(4)?,
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    pub fn requests(&self) -> Result<Vec<ContactRequest>, DeviceError> {
        let mut statement = self
            .db
            .prepare("SELECT id, name, server, received_at FROM received_requests ORDER BY received_at")?;
        Ok(statement
            .query_map([], |row| {
                Ok(ContactRequest {
                    id: row.get(0)?,
                    address: format!("{}@{}", row.get::<_, String>(1)?, row.get::<_, String>(2)?),
                    received_at: row.get(3)?,
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    /// A conversation, in the order this device stored it.
    pub fn messages(&self, contact: ContactId) -> Result<Vec<Message>, DeviceError> {
        let mut statement = self.db.prepare(
            "SELECT id, outgoing, text, sent_at, stored_at, delivered, failed, file_size, file_name, mime, stored,
                    expired
             FROM messages WHERE contact = ?1 ORDER BY id",
        )?;
        Ok(statement
            .query_map([contact], |row| {
                let size: Option<i64> = row.get(7)?;
                Ok(Message {
                    id: row.get(0)?,
                    contact,
                    outgoing: row.get(1)?,
                    text: row.get(2)?,
                    sent_at: row.get(3)?,
                    stored_at: row.get(4)?,
                    delivered: row.get(5)?,
                    failed: row.get(6)?,
                    file: match size {
                        Some(size) => Some(FileInfo {
                            name: row.get(8)?,
                            mime: row.get(9)?,
                            size: size.unsigned_abs(),
                            stored: row.get::<_, i64>(10)?.unsigned_abs(),
                        }),
                        None => None,
                    },
                    expired: row.get(11)?,
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    /// A request deposited for us: checked, and shown unless it is answered by itself.
    fn take_request(&mut self, transport: &dyn Transport, request: &[u8]) -> Result<Vec<Event>, DeviceError> {
        let own = self.own()?;
        let version = mail::requested_version(request).map_err(|_| ClientError::Protocol)?;
        let Some((_, static_key)) = own.static_keys.iter().find(|(v, _)| *v == version) else {
            return Ok(Vec::new());
        };
        let Ok(incoming) = mail::open_request(
            &own.session.identity.public(),
            &own.session.server,
            &own.session.name,
            static_key,
            request,
        ) else {
            return Ok(Vec::new());
        };
        let from = &incoming.from;
        // Who asks is only their own word until the server's lookup agrees (§14.2).
        if from.server != own.session.server || lookup(transport, &from.server, &from.name)?.identity != from.identity {
            return Ok(Vec::new());
        }
        if self.contact_by_identity(&from.identity)?.is_some() {
            return Ok(Vec::new());
        }
        let address = format!("{}@{}", from.name, from.server);
        let own_address = format!("{}@{}", own.session.name, own.session.server);
        let crossed = self.sent_request_id(&from.server, &from.name)?.is_some();
        if crossed && own_address > address {
            // Both asked at once: the one with the smaller address answers, the other waits for
            // its accept, so both end with one pairing secret.
            return Ok(Vec::new());
        }
        self.db.execute(
            "INSERT OR REPLACE INTO received_requests
                 (server, name, identity, static_version, static_key, static_signature, delivery_key, secret,
                  transcript, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                from.server,
                from.name,
                &from.identity.as_bytes()[..],
                from.static_key.version,
                &from.static_key.key.as_bytes()[..],
                &from.static_key.signature[..],
                &from.delivery_key.expose()[..],
                &incoming.secret.expose()[..],
                &incoming.transcript[..],
                now_ms()
            ],
        )?;
        let request = self.db.last_insert_rowid();
        if crossed {
            let contact = self.accept_request(transport, request)?;
            return Ok(vec![Event::ContactAdded { contact, address }]);
        }
        Ok(vec![Event::RequestReceived { request, address }])
    }

    /// Mail for us: an accept of a request we sent, or mail from a contact; anything else is
    /// dropped.
    fn take_mail(&mut self, bytes: &[u8]) -> Result<Vec<Event>, DeviceError> {
        let own = self.own()?;
        let me = own.session.identity.public();
        for (id, pending) in self.sent_requests()? {
            if !mail::is_accept(&pending, bytes) {
                continue;
            }
            let Ok(version) = mail::sealed_to(bytes) else { break };
            let Some((_, static_key)) = own.static_keys.iter().find(|(v, _)| *v == version) else {
                break;
            };
            let Ok((card, psk)) = mail::open_accept(&me, static_key, &pending, bytes) else {
                break;
            };
            // Our card in the request carried our newest static key of then, at most this one.
            let newest = own.static_keys.first().map_or(0, |(version, _)| *version);
            let address = format!("{}@{}", card.name, card.server);
            let tx = self.db.transaction()?;
            tx.execute("DELETE FROM sent_requests WHERE id = ?1", [id])?;
            let contact = insert_contact(&tx, &card, &psk, newest)?;
            tx.commit()?;
            self.queue(contact, &ChatMessage::PrekeysWanted(MAX_PREKEYS_WANTED))?;
            return Ok(vec![Event::ContactAdded { contact, address }]);
        }
        for row in self.all_contacts()? {
            let pair = Pair {
                from: &row.identity,
                to: &me,
                psk: &row.psk,
            };
            if !mail::tag_key(&pair).is_ok_and(|key| mail::tag_matches(&key, bytes)) {
                continue;
            }
            if row.blocked {
                return Ok(Vec::new());
            }
            let Some(payload) = self.open_from(&row, &pair, bytes)? else {
                return Ok(Vec::new());
            };
            return self.take_payload(&row, &payload);
        }
        match self.take_group_mail(bytes)? {
            Some(events) => Ok(events),
            None => {
                self.hold_mail(bytes)?;
                Ok(Vec::new())
            }
        }
    }

    /// Opens mail from a contact with the prekey it names, which then goes, or a static key.
    fn open_from(&mut self, row: &Row, pair: &Pair, bytes: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, DeviceError> {
        let Ok(prekey) = mail::sealed_to(bytes) else {
            return Ok(None);
        };
        if prekey == STATIC_KEY {
            let own = self.own()?;
            return Ok(own
                .static_keys
                .iter()
                .find_map(|(_, key)| mail::open(pair, key, bytes).ok()));
        }
        let seed: Option<Zeroizing<Vec<u8>>> = self
            .db
            .query_row(
                "SELECT seed FROM own_prekeys WHERE contact = ?1 AND id = ?2",
                params![row.id, prekey],
                |row| Ok(Zeroizing::new(row.get(0)?)),
            )
            .optional()?;
        let Some(seed) = seed else {
            return Ok(None);
        };
        let key = DecapsulationKey::from_seed(SecretBytes::from_slice(&seed)?)?;
        let opened = mail::open(pair, &key, bytes).ok();
        if opened.is_some() {
            // Forward secrecy: the prekey's private half goes once used (§10.7).
            self.db.execute(
                "DELETE FROM own_prekeys WHERE contact = ?1 AND id = ?2",
                params![row.id, prekey],
            )?;
        }
        Ok(opened)
    }

    fn take_payload(&mut self, row: &Row, payload: &[u8]) -> Result<Vec<Event>, DeviceError> {
        let Ok(Some(message)) = ChatMessage::decode(payload) else {
            return Ok(Vec::new());
        };
        let mut events = Vec::new();
        match message {
            ChatMessage::Text { id, sent_at_ms, text } => {
                let inserted = self.db.execute(
                    "INSERT OR IGNORE INTO messages (contact, message_id, outgoing, text, sent_at, stored_at)
                     VALUES (?1, ?2, 0, ?3, ?4, ?5)",
                    params![row.id, &id[..], text, i64::try_from(sent_at_ms).unwrap_or(0), now_ms()],
                )?;
                if inserted > 0 {
                    events.push(Event::MessageReceived {
                        contact: row.id,
                        message: self.db.last_insert_rowid(),
                    });
                }
                // Also for a resend of a text already here: its ack may have been lost.
                self.queue(row.id, &ChatMessage::Ack { id })?;
            }
            ChatMessage::Ack { id } => {
                let message: Option<(MessageRow, bool, Option<u32>)> = self
                    .db
                    .query_row(
                        "SELECT id, delivered, prekey FROM messages WHERE contact = ?1 AND outgoing = 1 AND message_id = ?2",
                        params![row.id, &id[..]],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                if let Some((message, false, prekey)) = message {
                    self.db
                        .execute("UPDATE messages SET delivered = 1 WHERE id = ?1", [message])?;
                    // The prekey is done with once its text is answered (§10.7).
                    if let Some(prekey) = prekey {
                        self.db.execute(
                            "DELETE FROM their_prekeys WHERE contact = ?1 AND id = ?2",
                            params![row.id, prekey],
                        )?;
                    }
                    events.push(Event::MessageDelivered {
                        contact: row.id,
                        message,
                    });
                }
            }
            ChatMessage::PrekeysWanted(count) => self.hand_out_prekeys(row.id, count)?,
            ChatMessage::Prekeys(prekeys) => {
                let now = now_ms();
                for (id, key) in prekeys {
                    self.db.execute(
                        "INSERT OR IGNORE INTO their_prekeys (contact, id, key, received_at) VALUES (?1, ?2, ?3, ?4)",
                        params![row.id, id, &key.as_bytes()[..], now],
                    )?;
                }
                // Keep the newest, but never one a text waits on.
                self.db.execute(
                    "DELETE FROM their_prekeys WHERE contact = ?1 AND id NOT IN
                         (SELECT prekey FROM messages WHERE contact = ?1 AND prekey IS NOT NULL AND delivered = 0)
                     AND id NOT IN (SELECT id FROM their_prekeys WHERE contact = ?1
                                    ORDER BY received_at DESC, id DESC LIMIT ?2)",
                    params![row.id, MAX_THEIR_PREKEYS],
                )?;
                self.db
                    .execute("UPDATE contacts SET prekeys_asked_at = 0 WHERE id = ?1", [row.id])?;
            }
            ChatMessage::StaticKey {
                version,
                key,
                signature,
            } => {
                let signed = SignedStaticKey {
                    version,
                    key,
                    signature,
                };
                if signed.vouched_by(&row.identity) {
                    if version > row.static_version {
                        self.db.execute(
                            "UPDATE contacts SET static_version = ?2, static_key = ?3 WHERE id = ?1",
                            params![row.id, version, &signed.key.as_bytes()[..]],
                        )?;
                    }
                    self.queue(row.id, &ChatMessage::StaticKeyTaken(version))?;
                }
            }
            ChatMessage::FileOffer { id, sent_at_ms, meta } => {
                if let Some(message) = self.take_offer(row.id, id, sent_at_ms, &meta)? {
                    events.push(Event::MessageReceived {
                        contact: row.id,
                        message,
                    });
                }
            }
            ChatMessage::RelayInvite(invite) if invite.purpose == airchat_protocol::relay::Purpose::Call => {
                events.extend(self.take_call_invite(row.id, &invite));
            }
            ChatMessage::RelayInvite(invite) if invite.purpose == airchat_protocol::relay::Purpose::Talk => {
                events.extend(self.take_talk_invite(row.id, &invite));
            }
            // Files no longer go over a relay (§15.1).
            ChatMessage::RelayInvite(_) => {}
            ChatMessage::FileDrop(drop) => events.extend(self.take_drop(row.id, &drop)?),
            ChatMessage::DeliveryKey(key) => {
                self.db.execute(
                    "UPDATE contacts SET delivery_key = ?2 WHERE id = ?1",
                    params![row.id, &key[..]],
                )?;
            }
            ChatMessage::UpdatePart {
                update_id,
                index,
                count,
                data,
            } => events = self.take_update_part(update_id, index, count, &data)?,
            ChatMessage::StaticKeyTaken(version) => {
                self.db.execute(
                    "UPDATE contacts SET our_static_taken = max(our_static_taken, ?2) WHERE id = ?1",
                    params![row.id, version],
                )?;
            }
            // Nothing else is taken from mail (§14.3).
            _ => {}
        }
        Ok(events)
    }

    /// Answers *prekeys wanted*: new prekeys, at most [`MAX_OWN_PREKEYS`] unused with one contact.
    fn hand_out_prekeys(&mut self, contact: ContactId, wanted: u8) -> Result<(), DeviceError> {
        let held: u32 = self.db.query_row(
            "SELECT count(*) FROM own_prekeys WHERE contact = ?1",
            [contact],
            |row| row.get(0),
        )?;
        let count = u32::from(wanted).min(MAX_OWN_PREKEYS.saturating_sub(held));
        let mut made = Vec::new();
        let now = now_ms();
        while made.len() < count as usize {
            let id = u32::from_be_bytes(random::array()?);
            if id == STATIC_KEY || made.iter().any(|(made, _)| *made == id) {
                continue;
            }
            let key = DecapsulationKey::generate()?;
            let inserted = self.db.execute(
                "INSERT OR IGNORE INTO own_prekeys (contact, id, seed, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![contact, id, &key.seed().expose()[..], now],
            )?;
            if inserted > 0 {
                made.push((id, key.encapsulation_key().clone()));
            }
        }
        for chunk in made.chunks(MAX_PREKEYS_PER_RECORD) {
            self.queue(contact, &ChatMessage::Prekeys(chunk.to_vec()))?;
        }
        Ok(())
    }

    /// Asks a contact for prekeys when few are left, at most once a day while unanswered.
    fn ask_for_prekeys(&mut self, contact: ContactId) -> Result<(), DeviceError> {
        let (unused, asked_at): (u32, i64) = self.db.query_row(
            "SELECT (SELECT count(*) FROM their_prekeys WHERE contact = ?1 AND id NOT IN
                        (SELECT prekey FROM messages WHERE contact = ?1 AND prekey IS NOT NULL)),
                    prekeys_asked_at
             FROM contacts WHERE id = ?1",
            [contact],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let now = now_ms();
        if unused < PREKEYS_LOW && now - asked_at > DAY_MS {
            let wanted = u8::try_from(u32::from(MAX_PREKEYS_WANTED).saturating_sub(unused))
                .unwrap_or(1)
                .max(1);
            self.queue(contact, &ChatMessage::PrekeysWanted(wanted))?;
            self.db.execute(
                "UPDATE contacts SET prekeys_asked_at = ?2 WHERE id = ?1",
                params![contact, now],
            )?;
        }
        Ok(())
    }

    /// Keeps a record for a contact in the outbox, sealed to its static key when flushed.
    pub(crate) fn queue(&mut self, contact: ContactId, message: &ChatMessage) -> Result<(), DeviceError> {
        let payload = Zeroizing::new(message.encode().map_err(|_| DeviceError::InvalidMessage)?);
        self.db.execute(
            "INSERT INTO outbox (contact, payload) VALUES (?1, ?2)",
            params![contact, &payload[..]],
        )?;
        Ok(())
    }

    fn seal_and_deposit(
        &self,
        transport: &dyn Transport,
        row: &Row,
        prekey: u32,
        prekey_key: Option<&EncapsulationKey>,
        payload: &[u8],
    ) -> Result<(), DeviceError> {
        let own = self.own()?;
        let me = own.session.identity.public();
        let pair = Pair {
            from: &me,
            to: &row.identity,
            psk: &row.psk,
        };
        let to = prekey_key.unwrap_or(&row.static_key);
        let sealed = mail::seal(&pair, to, prekey, payload)?;
        match deposit(transport, &row.name, &row.delivery_key, sealed) {
            // The contact changed its delivery key and the new one is on its way: wait for it.
            Err(DeviceError::Client(ClientError::Refused)) => Err(ClientError::Refused.into()),
            other => other,
        }
    }

    fn own_card(&self) -> Result<Card, DeviceError> {
        let own = self.own()?;
        let (version, key) = own.static_keys.first().ok_or(DeviceError::NotSignedIn)?;
        Ok(Card {
            server: own.session.server.clone(),
            name: own.session.name.clone(),
            identity: own.session.identity.public(),
            static_key: SignedStaticKey::new(&own.session.identity, *version, key.encapsulation_key()),
            delivery_key: own.delivery_key.clone(),
        })
    }

    fn sent_requests(&self) -> Result<Vec<(i64, PendingRequest)>, DeviceError> {
        let mut statement = self.db.prepare(
            "SELECT id, server, name, identity, static_version, static_key, static_signature, secret, transcript
             FROM sent_requests",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, u32>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, Vec<u8>>(6)?,
                Zeroizing::new(row.get::<_, Vec<u8>>(7)?),
                row.get::<_, Vec<u8>>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, server, name, identity, version, key, signature, secret, transcript) = row?;
            out.push((
                id,
                PendingRequest {
                    to: Peer {
                        server,
                        name,
                        identity: PublicIdentity::from_bytes(array(&identity)?),
                        static_key: SignedStaticKey {
                            version,
                            key: EncapsulationKey::from_bytes(&key)?,
                            signature: array(&signature)?,
                        },
                    },
                    secret: SecretBytes::from_slice(&secret)?,
                    transcript: array(&transcript)?,
                },
            ));
        }
        Ok(out)
    }

    fn sent_request_id(&self, server: &str, name: &str) -> Result<Option<i64>, DeviceError> {
        Ok(self
            .db
            .query_row(
                "SELECT id FROM sent_requests WHERE server = ?1 AND name = ?2",
                params![server, name],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn received_request(&self, id: RequestId) -> Result<Option<IncomingRequest>, DeviceError> {
        let row = self
            .db
            .query_row(
                "SELECT server, name, identity, static_version, static_key, static_signature, delivery_key, secret,
                        transcript
                 FROM received_requests WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, u32>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(6)?),
                        Zeroizing::new(row.get::<_, Vec<u8>>(7)?),
                        row.get::<_, Vec<u8>>(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((server, name, identity, version, key, signature, delivery_key, secret, transcript)) = row else {
            return Ok(None);
        };
        Ok(Some(IncomingRequest {
            from: Card {
                server,
                name,
                identity: PublicIdentity::from_bytes(array(&identity)?),
                static_key: SignedStaticKey {
                    version,
                    key: EncapsulationKey::from_bytes(&key)?,
                    signature: array(&signature)?,
                },
                delivery_key: SecretBytes::from_slice(&delivery_key)?,
            },
            secret: SecretBytes::from_slice(&secret)?,
            transcript: array(&transcript)?,
        }))
    }

    fn contact(&self, id: ContactId) -> Result<Option<Row>, DeviceError> {
        self.contact_where("id = ?1", &id)
    }

    fn contact_by_address(&self, server: &str, name: &str) -> Result<Option<ContactId>, DeviceError> {
        Ok(self
            .db
            .query_row(
                "SELECT id FROM contacts WHERE server = ?1 AND name = ?2",
                params![server, name],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn contact_by_identity(&self, identity: &PublicIdentity) -> Result<Option<Row>, DeviceError> {
        self.contact_where("identity = ?1", &&identity.as_bytes()[..])
    }

    fn all_contacts(&self) -> Result<Vec<Row>, DeviceError> {
        let ids: Vec<ContactId> = {
            let mut statement = self.db.prepare("SELECT id FROM contacts")?;
            statement.query_map([], |row| row.get(0))?.collect::<Result<_, _>>()?
        };
        let mut rows = Vec::new();
        for id in ids {
            rows.extend(self.contact(id)?);
        }
        Ok(rows)
    }

    fn contact_where(&self, condition: &str, value: &dyn rusqlite::ToSql) -> Result<Option<Row>, DeviceError> {
        let row = self
            .db
            .query_row(
                &format!(
                    "SELECT id, name, identity, psk, static_version, static_key, delivery_key, blocked
                     FROM contacts WHERE {condition}"
                ),
                [value],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(3)?),
                        row.get::<_, u32>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(6)?),
                        row.get::<_, bool>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, name, identity, psk, static_version, static_key, delivery_key, blocked)) = row else {
            return Ok(None);
        };
        Ok(Some(Row {
            id,
            blocked,
            name,
            identity: PublicIdentity::from_bytes(array(&identity)?),
            psk: SecretBytes::from_slice(&psk)?,
            static_version,
            static_key: EncapsulationKey::from_bytes(&static_key)?,
            delivery_key: SecretBytes::from_slice(&delivery_key)?,
        }))
    }
}

/// `our_static` is the version of our static key the contact got with our card.
fn insert_contact(
    tx: &rusqlite::Transaction,
    card: &Card,
    psk: &SecretBytes<32>,
    our_static: u32,
) -> Result<ContactId, DeviceError> {
    tx.execute(
        "INSERT OR REPLACE INTO contacts
             (server, name, identity, psk, static_version, static_key, delivery_key, added_at, our_static_taken)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            card.server,
            card.name,
            &card.identity.as_bytes()[..],
            &psk.expose()[..],
            card.static_key.version,
            &card.static_key.key.as_bytes()[..],
            &card.delivery_key.expose()[..],
            now_ms(),
            our_static
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// `name` or `name@server`, as typed: the server's and the account's name, checked (§13.1).
fn parse_address(typed: &str, own_server: &str) -> Result<(String, String), DeviceError> {
    let typed = typed.trim().to_lowercase();
    let (name, server) = typed.split_once('@').unwrap_or((&typed, own_server));
    if check_name(name).is_err() || check_server(server).is_err() {
        return Err(DeviceError::InvalidAddress);
    }
    Ok((server.to_owned(), name.to_owned()))
}

/// An account's keys, from its server, checked (§14.1).
pub(crate) fn lookup(transport: &dyn Transport, server: &str, name: &str) -> Result<Peer, DeviceError> {
    match exchange(transport, &Request::Lookup { name: name.into() }) {
        Ok(Answer::Keys { identity, static_key }) if static_key.vouched_by(&identity) => Ok(Peer {
            server: server.into(),
            name: name.into(),
            identity,
            static_key,
        }),
        Ok(_) | Err(ClientError::Refused) => Err(DeviceError::NoSuch),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn deposit(
    transport: &dyn Transport,
    name: &str,
    delivery_key: &SecretBytes<32>,
    mail: Vec<u8>,
) -> Result<(), DeviceError> {
    let request = Request::Deposit {
        name: name.into(),
        delivery_key: delivery_key.clone(),
        mail,
    };
    match exchange(transport, &request)? {
        Answer::Done => Ok(()),
        _ => Err(ClientError::Protocol.into()),
    }
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], DeviceError> {
    bytes.try_into().map_err(|_| DeviceError::NoSuch)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Instant;

    use airchatplus_server::store::Waiting;

    use super::*;
    use crate::testing::{Down, PASSWORD, SERVER, Server, TEST_PIN_PARAMS, TODAY};

    pub(crate) fn device(server: &Server, name: &str) -> (tempfile::TempDir, Device) {
        let dir = tempfile::tempdir().unwrap();
        let (mut device, _) = Device::create(dir.path(), b"123456", TEST_PIN_PARAMS).unwrap();
        device.register(server, SERVER, name, PASSWORD).unwrap();
        (dir, device)
    }

    /// A mailbox connection, as the platform runs it: open it, then hand over everything waiting
    /// until nothing is left, saying *taken* for what the device took.
    pub(crate) fn connect(server: &Server, device: &mut Device) -> Vec<Event> {
        let nonce = server.service.borrow_mut().mailbox_challenge(Instant::now()).unwrap();
        let opening = device
            .on_frame(server, &ServerFrame::Challenge { nonce }.encode())
            .unwrap()
            .reply
            .unwrap();
        let DeviceFrame::Authorized(authorized) = DeviceFrame::decode(&opening).unwrap() else {
            panic!("no opening frame");
        };
        let (name, _) = server
            .service
            .borrow_mut()
            .open_mailbox(&authorized, &nonce, Instant::now(), TODAY)
            .unwrap();
        let mut events = Vec::new();
        let mut after = 0;
        loop {
            let waiting = server.service.borrow().waiting(&name, after).unwrap();
            if waiting.is_empty() {
                return events;
            }
            for waiting in waiting {
                let (id, frame) = match waiting {
                    Waiting::Mail { id, mail } => (id, ServerFrame::Mail { id: id as u64, mail }),
                    Waiting::Request { id, request } => (id, ServerFrame::Request { id: id as u64, request }),
                };
                let outcome = device.on_frame(server, &frame.encode()).unwrap();
                events.extend(outcome.events);
                if let Some(reply) = outcome.reply {
                    assert!(matches!(DeviceFrame::decode(&reply), Ok(DeviceFrame::Taken { .. })));
                    server.service.borrow().taken(&name, id).unwrap();
                }
                after = id;
            }
        }
    }

    /// Both connect until neither gets anything new.
    fn settle(server: &Server, a: &mut Device, b: &mut Device) -> (Vec<Event>, Vec<Event>) {
        let (mut events_a, mut events_b) = (Vec::new(), Vec::new());
        for _ in 0..6 {
            events_a.extend(connect(server, a));
            events_b.extend(connect(server, b));
        }
        (events_a, events_b)
    }

    fn own_prekeys(device: &Device) -> u32 {
        device
            .db
            .query_row("SELECT count(*) FROM own_prekeys", [], |row| row.get(0))
            .unwrap()
    }

    pub(crate) fn pair(
        server: &Server,
    ) -> (
        (tempfile::TempDir, Device),
        (tempfile::TempDir, Device),
        ContactId,
        ContactId,
    ) {
        let (dir_a, mut ayla) = device(server, "ayla");
        let (dir_b, mut berk) = device(server, "berk");
        ayla.add_contact(server, "berk").unwrap();
        let events = connect(server, &mut berk);
        let [Event::RequestReceived { request, address }] = &events[..] else {
            panic!("{events:?}");
        };
        assert_eq!(address, "ayla@chat.example.org");
        let berk_sees_ayla = berk.accept_request(server, *request).unwrap();
        let events = connect(server, &mut ayla);
        let Some(Event::ContactAdded { contact, address }) = events.first() else {
            panic!("{events:?}");
        };
        assert_eq!(address, "berk@chat.example.org");
        let ayla_sees_berk = *contact;
        settle(server, &mut ayla, &mut berk);
        ((dir_a, ayla), (dir_b, berk), ayla_sees_berk, berk_sees_ayla)
    }

    #[test]
    fn two_accounts_become_contacts_and_talk() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        assert_eq!(ayla.contacts().unwrap()[0].address, "berk@chat.example.org");
        assert!(berk.requests().unwrap().is_empty());
        // Both handed the other 24 prekeys.
        assert_eq!(own_prekeys(&ayla), 24);
        assert_eq!(own_prekeys(&berk), 24);

        let sent = ayla.send_text(&server, to_berk, "Merhaba Berk!").unwrap();
        let events = connect(&server, &mut berk);
        let [Event::MessageReceived { contact, message }] = events[..] else {
            panic!("{events:?}");
        };
        assert_eq!(contact, to_ayla);
        let received = berk.messages(to_ayla).unwrap();
        assert_eq!(received[0].id, message);
        assert_eq!(received[0].text, "Merhaba Berk!");
        assert!(!received[0].outgoing);
        assert_eq!(own_prekeys(&berk), 23, "the prekey it was sealed to is gone");

        let events = connect(&server, &mut ayla);
        assert_eq!(
            events,
            [Event::MessageDelivered {
                contact: to_berk,
                message: sent
            }]
        );
        assert!(ayla.messages(to_berk).unwrap()[0].delivered);
        // And back.
        berk.send_text(&server, to_ayla, "Selam Ayla").unwrap();
        let events = connect(&server, &mut ayla);
        assert!(matches!(events[..], [Event::MessageReceived { .. }]));
    }

    #[test]
    fn a_text_sent_offline_arrives_once() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        let sent = ayla.send_text(&Down, to_berk, "while offline").unwrap();
        assert!(connect(&server, &mut berk).is_empty(), "nothing deposited");
        ayla.flush(&server).unwrap();
        // A second flush before the ack deposits it again; the contact keeps it once.
        ayla.flush(&server).unwrap();
        connect(&server, &mut berk);
        assert_eq!(berk.messages(to_ayla).unwrap().len(), 1);
        let events = connect(&server, &mut ayla);
        assert!(events.contains(&Event::MessageDelivered {
            contact: to_berk,
            message: sent
        }));
    }

    #[test]
    fn crossed_requests_end_in_one_pairing() {
        let server = Server::new();
        let (_a, mut ayla) = device(&server, "ayla");
        let (_b, mut berk) = device(&server, "berk");
        ayla.add_contact(&server, "berk").unwrap();
        berk.add_contact(&server, "ayla").unwrap();
        let (events_a, events_b) = settle(&server, &mut ayla, &mut berk);
        assert!(
            events_a.iter().any(|e| matches!(e, Event::ContactAdded { .. })),
            "{events_a:?}"
        );
        assert!(
            events_b.iter().any(|e| matches!(e, Event::ContactAdded { .. })),
            "{events_b:?}"
        );
        assert!(ayla.requests().unwrap().is_empty() && berk.requests().unwrap().is_empty());
        let to_berk = ayla.contacts().unwrap()[0].id;
        ayla.send_text(&server, to_berk, "tek eşleşme").unwrap();
        let events = connect(&server, &mut berk);
        assert!(matches!(events[..], [Event::MessageReceived { .. }]), "{events:?}");
    }

    #[test]
    fn requests_can_be_declined_unseen_and_strangers_are_not_heard() {
        let server = Server::new();
        let (_a, mut ayla) = device(&server, "ayla");
        let (_b, mut berk) = device(&server, "berk");
        assert!(matches!(ayla.add_contact(&server, "nobody"), Err(DeviceError::NoSuch)));
        assert!(matches!(
            ayla.add_contact(&server, "ayla"),
            Err(DeviceError::InvalidAddress)
        ));
        assert!(matches!(
            ayla.add_contact(&server, "berk@other.example.org"),
            Err(DeviceError::OtherServer)
        ));
        ayla.add_contact(&server, "berk").unwrap();
        let [Event::RequestReceived { request, .. }] = connect(&server, &mut berk)[..] else {
            panic!();
        };
        berk.decline_request(request).unwrap();
        assert!(connect(&server, &mut ayla).is_empty());
        assert!(ayla.contacts().unwrap().is_empty() && berk.contacts().unwrap().is_empty());
    }

    /// `a` asks `b`, `b` accepts, and both settle: their ids for each other.
    pub(crate) fn befriend(server: &Server, a: &mut Device, b: &mut Device) -> (ContactId, ContactId) {
        let b_name = b.address().unwrap().split('@').next().unwrap().to_owned();
        a.add_contact(server, &b_name).unwrap();
        let events = connect(server, b);
        let Some(Event::RequestReceived { request, .. }) = events.first() else {
            panic!("{events:?}");
        };
        let a_in_b = b.accept_request(server, *request).unwrap();
        settle(server, a, b);
        let b_in_a = a
            .contacts()
            .unwrap()
            .into_iter()
            .find(|c| c.address.starts_with(&b_name))
            .unwrap()
            .id;
        (b_in_a, a_in_b)
    }

    fn delivered(device: &Device, contact: ContactId) -> Vec<bool> {
        device.messages(contact).unwrap().iter().map(|m| m.delivered).collect()
    }

    #[test]
    fn a_blocked_contact_can_no_longer_leave_mail() {
        let server = Server::new();
        let (_a, mut ayla) = device(&server, "ayla");
        let (_b, mut berk) = device(&server, "berk");
        let (_c, mut cem) = device(&server, "cem");
        let (berk_in_ayla, ayla_in_berk) = befriend(&server, &mut ayla, &mut berk);
        let (cem_in_ayla, ayla_in_cem) = befriend(&server, &mut ayla, &mut cem);

        ayla.block(&server, berk_in_ayla).unwrap();
        assert!(
            ayla.contacts()
                .unwrap()
                .iter()
                .any(|c| c.id == berk_in_ayla && c.blocked)
        );
        assert!(matches!(
            ayla.send_text(&server, berk_in_ayla, "no"),
            Err(DeviceError::Blocked)
        ));
        // Refused at the server: berk's text stays as sending.
        berk.send_text(&server, ayla_in_berk, "from berk").unwrap();
        assert!(connect(&server, &mut ayla).is_empty());
        assert_eq!(delivered(&berk, ayla_in_berk), [false]);

        // Cem's first try fails too, until the new key reaches it; then it gets through.
        cem.send_text(&server, ayla_in_cem, "from cem").unwrap();
        assert!(connect(&server, &mut ayla).is_empty());
        connect(&server, &mut cem);
        let events = connect(&server, &mut ayla);
        assert!(matches!(events[..], [Event::MessageReceived { contact, .. }] if contact == cem_in_ayla));

        // Taken back: berk gets the key, and its text arrives.
        ayla.unblock(&server, berk_in_ayla).unwrap();
        connect(&server, &mut berk);
        let events = connect(&server, &mut ayla);
        assert!(matches!(events[..], [Event::MessageReceived { contact, .. }] if contact == berk_in_ayla));
        connect(&server, &mut berk);
        assert_eq!(delivered(&berk, ayla_in_berk), [true]);
    }

    /// Stage 2 gate: after traffic the server holds only waiting ciphertext and public keys, and
    /// neither it nor the devices' disks hold a text in clear.
    #[test]
    fn texts_are_nowhere_in_clear() {
        let server = Server::new();
        let ((dir_a, mut ayla), (dir_b, mut berk), to_berk, _) = pair(&server);
        ayla.send_text(&server, to_berk, "GIZLI-METIN-CANARY").unwrap();
        let in_server = |needle: &[u8]| {
            server
                .service
                .borrow()
                .store_dump()
                .iter()
                .any(|value| value.windows(needle.len()).any(|w| w == needle))
        };
        assert!(!in_server(b"GIZLI-METIN-CANARY"), "waiting mail is ciphertext");
        connect(&server, &mut berk);
        connect(&server, &mut ayla);
        assert!(!in_server(b"GIZLI-METIN-CANARY"));
        for dir in [&dir_a, &dir_b] {
            for entry in std::fs::read_dir(dir.path()).unwrap() {
                let bytes = std::fs::read(entry.unwrap().path()).unwrap();
                assert!(!bytes.windows(18).any(|w| w == b"GIZLI-METIN-CANARY"));
                assert!(!bytes.windows(4).any(|w| w == b"berk"), "not even a contact's name");
            }
        }
    }
}
