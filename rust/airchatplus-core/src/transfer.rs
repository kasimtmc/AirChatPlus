//! Files between contacts (protocol §8.4, §15.3): the offer and a relay invite go in mail; the
//! content goes live over a relay room, through a contact link (§6), and never rests on a server.
//!
//! The sender opens the room and the link; the receiver joins, asks for the chunks in order, checks
//! the whole file's SHA-256 and acknowledges it over the link. Three hours after the offer the
//! sender gives up and the message shows as not sent; the receiver drops what it did not get.
//!
//! The platform carries the bytes: it opens a WebSocket for each of [`Device::relays`], sends the
//! join, and hands the core what the relay sends ([`Device::relay_ready`], [`Device::relay_frame`]).

use airchat_protocol::{
    chat::{ChatMessage, FileMeta, MAX_CHUNKS_PER_REQUEST, MESSAGE_ID_LEN, Unavailable},
    crypto::{
        SecretBytes,
        hash::sha256,
        kem::{DecapsulationKey, EncapsulationKey},
        random,
    },
    identity::PublicIdentity,
    link::{Initiator, LocalKeys, Record, RemoteKeys, Responder, Session, TagKey, epoch_at},
    relay::{Invite, Join, Purpose, RoomId, TOKEN_LEN},
};
use airchat_storage::files::{CHUNK_LEN, chunk_count, chunk_len};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::{
    account::Transport,
    device::{Device, DeviceError, now_ms},
    mailbox::{ContactId, Event, MessageRow},
};

/// The sender tries this long after the offer, then the message is not sent (§15.3).
pub const WINDOW_MS: i64 = 3 * 3600 * 1000;
/// Largest file sent: it is read whole into memory to be stored.
pub const MAX_FILE_BYTES: usize = 64 << 20;

/// A room to open or join: the platform connects to the relay and sends `join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayJob {
    pub room: RoomId,
    pub join: Vec<u8>,
}

/// What a relay frame leads to: frames to send back, and whether the room is done with.
#[derive(Debug, Default)]
pub struct RelayStep {
    pub send: Vec<Vec<u8>>,
    pub done: bool,
    pub events: Vec<Event>,
}

/// A kept room: its id, token, whether we open it, and when its file was offered.
type RelayRow = (Vec<u8>, Zeroizing<Vec<u8>>, bool, i64);

/// A link going on in one room.
pub(crate) struct Transfer {
    info: Info,
    phase: Phase,
}

/// Which file of which contact a room is for.
#[derive(Clone, Copy)]
struct Info {
    contact: ContactId,
    message: MessageRow,
    message_id: [u8; MESSAGE_ID_LEN],
}

enum Phase {
    /// The sender, after message 1.
    Initiated(Initiator),
    /// The receiver, waiting for message 1.
    Waiting,
    /// The receiver, after message 2.
    Responded(Responder),
    /// The link is up; `received` is how much of the file the receiver has, synced or not.
    Open { session: Session, received: u64 },
}

/// What a link needs of a contact.
struct Peer {
    identity: PublicIdentity,
    static_key: EncapsulationKey,
    psk: SecretBytes<32>,
}

impl Device {
    /// Sends a file: kept encrypted here, offered in mail with an invite, and served over the relay
    /// while the receiver fetches it, for at most three hours.
    pub fn send_file(
        &mut self,
        transport: &dyn Transport,
        contact: ContactId,
        bytes: &[u8],
        mime: &str,
        name: &str,
    ) -> Result<MessageRow, DeviceError> {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(DeviceError::InvalidMessage);
        }
        self.own()?;
        // A contact, not blocked.
        self.peer(contact)?;
        let message_id = random::array::<MESSAGE_ID_LEN>()?;
        let now = now_ms();
        let meta = FileMeta {
            name: name.into(),
            mime: mime.into(),
            size: bytes.len() as u64,
            sha256: sha256(&[bytes]),
            thumbnail: None,
        };
        let offer = ChatMessage::FileOffer {
            id: message_id,
            sent_at_ms: u64::try_from(now).unwrap_or(0),
            meta: meta.clone(),
        };
        // Checks what the offer carries before anything is kept.
        offer.encode().map_err(|_| DeviceError::InvalidMessage)?;
        let row = self.insert_file(contact, &message_id, true, &meta, now)?;
        let mut stored = 0u64;
        for (index, chunk) in bytes.chunks(CHUNK_LEN).enumerate() {
            self.files.write_chunk(row, stored, index as u64, chunk)?;
            stored += chunk.len() as u64;
        }
        if stored > 0 {
            self.files.sync(row)?;
        }
        self.db.execute(
            "UPDATE messages SET stored = ?2 WHERE id = ?1",
            params![row, stored as i64],
        )?;
        let invite = Invite::new(2, Purpose::File, message_id)?;
        self.keep_relay(&invite, contact, row, true, now)?;
        self.queue(contact, &offer)?;
        self.queue(contact, &ChatMessage::RelayInvite(invite))?;
        let _ = self.flush(transport);
        Ok(row)
    }

    /// The rooms to be in: the sender's for files still within their window, and the receiver's
    /// for invites it got. Gives up on files past their window first.
    pub fn relays(&mut self) -> Result<Vec<RelayJob>, DeviceError> {
        self.relays_at(now_ms())
    }

    pub(crate) fn relays_at(&mut self, now: i64) -> Result<Vec<RelayJob>, DeviceError> {
        self.expire_files(now)?;
        let calls = self.call_jobs()?;
        let rows: Vec<RelayRow> = {
            let mut statement = self.db.prepare(
                "SELECT relays.room, relays.token, relays.opener, messages.sent_at FROM relays
                 JOIN messages ON messages.id = relays.message",
            )?;
            statement
                .query_map([], |row| {
                    Ok((row.get(0)?, Zeroizing::new(row.get(1)?), row.get(2)?, row.get(3)?))
                })?
                .collect::<Result<_, _>>()?
        };
        let mut jobs = Vec::new();
        for (room, token, opener, sent_at) in rows {
            let room: RoomId = room.try_into().map_err(|_| DeviceError::NoSuch)?;
            if self.transfers.contains_key(&room) {
                continue;
            }
            let token: [u8; TOKEN_LEN] = token[..].try_into().map_err(|_| DeviceError::NoSuch)?;
            // The opener waits for what is left of the window; a joiner, a minute.
            let left = ((sent_at + WINDOW_MS - now).max(60_000) + 59_999) / 60_000;
            let wait = if opener {
                u16::try_from(left).unwrap_or(180).min(180)
            } else {
                1
            };
            let join = Join::new(room, Zeroizing::new(token), 2, wait)?;
            jobs.push(RelayJob {
                room,
                join: join.encode(),
            });
        }
        jobs.extend(calls);
        Ok(jobs)
    }

    /// A file's content, once here whole (or, for the sender, kept until delivered).
    pub fn read_file(&self, message: MessageRow) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        let (size, stored, _) = self.file_state(message)?;
        if stored < size {
            return Err(DeviceError::NoSuch);
        }
        let length = usize::try_from(size).map_err(|_| DeviceError::NoSuch)?;
        Ok(self.files.read(message, size, 0, length)?)
    }

    /// The relay said *ready*: the sender starts the link (message 1).
    pub fn relay_ready(&mut self, room: &RoomId) -> Result<RelayStep, DeviceError> {
        if self.is_call_room(room) {
            return self.call_ready(room);
        }
        let Some((contact, message, opener)) = self.relay_row(room)? else {
            return Ok(RelayStep {
                done: true,
                ..RelayStep::default()
            });
        };
        let message_id = self.message_id(message)?;
        let mut step = RelayStep::default();
        let phase = if opener {
            let (initiator, first) = self.start_link(contact)?;
            step.send.push(first);
            Phase::Initiated(initiator)
        } else {
            Phase::Waiting
        };
        self.transfers.insert(
            *room,
            Transfer {
                info: Info {
                    contact,
                    message,
                    message_id,
                },
                phase,
            },
        );
        Ok(step)
    }

    /// A frame the relay passed on from the other end.
    pub fn relay_frame(&mut self, room: &RoomId, frame: &[u8]) -> Result<RelayStep, DeviceError> {
        if self.is_call_room(room) {
            return self.call_frame(room, frame);
        }
        let Some(transfer) = self.transfers.remove(room) else {
            return Ok(RelayStep {
                done: true,
                ..RelayStep::default()
            });
        };
        let mut step = RelayStep::default();
        let result = self.advance(transfer, frame, &mut step);
        match result {
            Ok(Some(transfer)) => {
                self.transfers.insert(*room, transfer);
            }
            Ok(None) => step.done = true,
            Err(_) => step.done = true,
        }
        if step.done {
            self.transfers.remove(room);
        }
        Ok(step)
    }

    /// The relay connection ended: whatever went on in the room stops; it may be opened again.
    pub fn relay_closed(&mut self, room: &RoomId) {
        self.call_closed(room);
        self.transfers.remove(room);
    }

    fn advance(
        &mut self,
        transfer: Transfer,
        frame: &[u8],
        step: &mut RelayStep,
    ) -> Result<Option<Transfer>, DeviceError> {
        let Transfer { info, phase } = transfer;
        let phase = match phase {
            Phase::Initiated(initiator) => {
                let (session, third) = self.finish_link(initiator, frame)?;
                step.send.push(third);
                Phase::Open { session, received: 0 }
            }
            Phase::Waiting => {
                let (responder, second) = self.answer_link(info.contact, frame)?;
                step.send.push(second);
                Phase::Responded(responder)
            }
            Phase::Responded(responder) => {
                let mut session = responder.finish(frame)?.session;
                // The receiver asks first, from what it already has.
                let (_, received, _) = self.file_state(info.message)?;
                match self.ask_for_chunks(&info, &mut session, received)? {
                    Some(request) => step.send.push(request),
                    None => return Ok(None),
                }
                Phase::Open { session, received }
            }
            Phase::Open {
                mut session,
                mut received,
            } => {
                let payload = match session.open(frame)? {
                    Record::Close => return Ok(None),
                    Record::Data(payload) => payload,
                };
                let keep = self.take_record(&info, &mut session, &mut received, &payload, step)?;
                if !keep {
                    step.send.push(session.seal_close()?);
                    return Ok(None);
                }
                Phase::Open { session, received }
            }
        };
        Ok(Some(Transfer { info, phase }))
    }

    /// A record over an open link: chunk requests for the sender, chunks and the end for the
    /// receiver. False when the link is done.
    fn take_record(
        &mut self,
        transfer: &Info,
        session: &mut Session,
        received: &mut u64,
        payload: &[u8],
        step: &mut RelayStep,
    ) -> Result<bool, DeviceError> {
        let Ok(Some(message)) = ChatMessage::decode(payload) else {
            return Ok(true);
        };
        let (size, stored, outgoing) = self.file_state(transfer.message)?;
        match message {
            ChatMessage::ChunkRequest { id, first, count } if id == transfer.message_id && outgoing => {
                if stored < size {
                    let gone = ChatMessage::FileUnavailable {
                        id,
                        reason: Unavailable::Gone,
                    };
                    step.send
                        .push(session.seal(&gone.encode().map_err(|_| DeviceError::InvalidMessage)?)?);
                    return Ok(true);
                }
                let end = (first + u64::from(count)).min(chunk_count(size));
                for index in first..end {
                    let data = self.files.read_chunk(transfer.message, size, index)?;
                    let chunk = ChatMessage::Chunk { id, index, data };
                    step.send
                        .push(session.seal(&chunk.encode().map_err(|_| DeviceError::InvalidMessage)?)?);
                }
                Ok(true)
            }
            ChatMessage::Ack { id } if id == transfer.message_id && outgoing => {
                self.db
                    .execute("UPDATE messages SET delivered = 1 WHERE id = ?1", [transfer.message])?;
                self.db
                    .execute("DELETE FROM relays WHERE message = ?1", [transfer.message])?;
                step.events.push(Event::MessageDelivered {
                    contact: transfer.contact,
                    message: transfer.message,
                });
                Ok(false)
            }
            ChatMessage::Chunk { id, index, data } if id == transfer.message_id && !outgoing => {
                // Only the next chunk, of the right length; anything else is stale.
                if index != *received / CHUNK_LEN as u64 || data.len() != chunk_len(size, index) {
                    return Ok(true);
                }
                self.files.write_chunk(transfer.message, *received, index, &data)?;
                *received += data.len() as u64;
                // What is synced is what the database records, so a transfer resumes from there.
                let batch_end = (index + 1) % u64::from(MAX_CHUNKS_PER_REQUEST) == 0;
                if *received == size || batch_end {
                    self.files.sync(transfer.message)?;
                    self.db.execute(
                        "UPDATE messages SET stored = ?2 WHERE id = ?1",
                        params![transfer.message, *received as i64],
                    )?;
                }
                if *received < size {
                    if batch_end && let Some(request) = self.ask_for_chunks(transfer, session, *received)? {
                        step.send.push(request);
                    }
                    return Ok(true);
                }
                self.finish_receiving(transfer, session, step)?;
                Ok(false)
            }
            ChatMessage::FileUnavailable { id, .. } if id == transfer.message_id => Ok(false),
            _ => Ok(true),
        }
    }

    /// The whole file is here: check it, and acknowledge it over the link.
    fn finish_receiving(
        &mut self,
        transfer: &Info,
        session: &mut Session,
        step: &mut RelayStep,
    ) -> Result<(), DeviceError> {
        let (size, _, _) = self.file_state(transfer.message)?;
        let expected: Vec<u8> = self.db.query_row(
            "SELECT file_sha256 FROM messages WHERE id = ?1",
            [transfer.message],
            |row| row.get(0),
        )?;
        let mut hasher = airchat_protocol::crypto::hash::Sha256Stream::default();
        for index in 0..chunk_count(size) {
            hasher.update(&self.files.read_chunk(transfer.message, size, index)?);
        }
        if hasher.finish()[..] != expected[..] {
            // Not what was offered: start again from nothing.
            self.files.delete(transfer.message)?;
            self.db
                .execute("UPDATE messages SET stored = 0 WHERE id = ?1", [transfer.message])?;
            return Ok(());
        }
        self.db
            .execute("UPDATE messages SET delivered = 1 WHERE id = ?1", [transfer.message])?;
        self.db
            .execute("DELETE FROM relays WHERE message = ?1", [transfer.message])?;
        let ack = ChatMessage::Ack {
            id: transfer.message_id,
        };
        step.send
            .push(session.seal(&ack.encode().map_err(|_| DeviceError::InvalidMessage)?)?);
        step.events.push(Event::FileReceived {
            contact: transfer.contact,
            message: transfer.message,
        });
        Ok(())
    }

    /// The next chunks to ask for, from the first one not stored.
    fn ask_for_chunks(
        &self,
        transfer: &Info,
        session: &mut Session,
        received: u64,
    ) -> Result<Option<Vec<u8>>, DeviceError> {
        let (size, _, _) = self.file_state(transfer.message)?;
        let first = received / CHUNK_LEN as u64;
        let left = chunk_count(size) - first;
        if left == 0 {
            return Ok(None);
        }
        let request = ChatMessage::ChunkRequest {
            id: transfer.message_id,
            first,
            count: u16::try_from(left.min(u64::from(MAX_CHUNKS_PER_REQUEST))).unwrap_or(1),
        };
        Ok(Some(
            session.seal(&request.encode().map_err(|_| DeviceError::InvalidMessage)?)?,
        ))
    }

    /// A file offer from a contact, in mail.
    pub(crate) fn take_offer(
        &mut self,
        contact: ContactId,
        id: [u8; MESSAGE_ID_LEN],
        sent_at: u64,
        meta: &FileMeta,
    ) -> Result<Option<MessageRow>, DeviceError> {
        let known: Option<i64> = self
            .db
            .query_row(
                "SELECT id FROM messages WHERE contact = ?1 AND outgoing = 0 AND message_id = ?2",
                params![contact, &id[..]],
                |row| row.get(0),
            )
            .optional()?;
        if known.is_some() {
            return Ok(None);
        }
        Ok(Some(self.insert_file(
            contact,
            &id,
            false,
            meta,
            i64::try_from(sent_at).unwrap_or(0),
        )?))
    }

    /// An invite from a contact, in mail: kept to join if it is for a file it offered us.
    pub(crate) fn take_invite(&mut self, contact: ContactId, invite: &Invite) -> Result<(), DeviceError> {
        if invite.purpose != Purpose::File || invite.size != 2 {
            return Ok(());
        }
        let message: Option<(i64, bool)> = self
            .db
            .query_row(
                "SELECT id, delivered FROM messages WHERE contact = ?1 AND outgoing = 0 AND message_id = ?2
                 AND file_size IS NOT NULL",
                params![contact, &invite.reference[..]],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((message, false)) = message {
            self.db.execute("DELETE FROM relays WHERE message = ?1", [message])?;
            self.keep_relay(invite, contact, message, false, now_ms())?;
        }
        Ok(())
    }

    /// Files past their window: the sender's show as not sent, the receiver's are dropped.
    fn expire_files(&mut self, now: i64) -> Result<(), DeviceError> {
        let gone: Vec<(i64, bool)> = {
            let mut statement = self.db.prepare(
                "SELECT id, outgoing FROM messages WHERE file_size IS NOT NULL AND delivered = 0 AND failed = 0
                 AND sent_at <= ?1",
            )?;
            statement
                .query_map([now - WINDOW_MS], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (message, outgoing) in gone {
            self.db.execute("DELETE FROM relays WHERE message = ?1", [message])?;
            self.db
                .execute("UPDATE messages SET failed = 1 WHERE id = ?1", [message])?;
            if !outgoing {
                self.files.delete(message)?;
                self.db
                    .execute("UPDATE messages SET stored = 0 WHERE id = ?1", [message])?;
            }
        }
        Ok(())
    }

    fn insert_file(
        &mut self,
        contact: ContactId,
        id: &[u8; MESSAGE_ID_LEN],
        outgoing: bool,
        meta: &FileMeta,
        sent_at: i64,
    ) -> Result<MessageRow, DeviceError> {
        self.db.execute(
            "INSERT INTO messages (contact, message_id, outgoing, text, sent_at, stored_at, file_size, file_sha256, mime,
                                   file_name)
             VALUES (?1, ?2, ?3, '', ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                contact,
                &id[..],
                outgoing,
                sent_at,
                now_ms(),
                meta.size as i64,
                &meta.sha256[..],
                meta.mime,
                meta.name
            ],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    fn keep_relay(
        &mut self,
        invite: &Invite,
        contact: ContactId,
        message: MessageRow,
        opener: bool,
        now: i64,
    ) -> Result<(), DeviceError> {
        self.db.execute(
            "INSERT OR REPLACE INTO relays (room, token, contact, message, opener, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![&invite.room[..], &invite.token[..], contact, message, opener, now],
        )?;
        Ok(())
    }

    fn relay_row(&self, room: &RoomId) -> Result<Option<(ContactId, MessageRow, bool)>, DeviceError> {
        Ok(self
            .db
            .query_row(
                "SELECT contact, message, opener FROM relays WHERE room = ?1",
                [&room[..]],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?)
    }

    fn message_id(&self, message: MessageRow) -> Result<[u8; MESSAGE_ID_LEN], DeviceError> {
        let id: Vec<u8> = self
            .db
            .query_row("SELECT message_id FROM messages WHERE id = ?1", [message], |row| {
                row.get(0)
            })?;
        id.try_into().map_err(|_| DeviceError::NoSuch)
    }

    /// Size, bytes stored, and whether we send it.
    fn file_state(&self, message: MessageRow) -> Result<(u64, u64, bool), DeviceError> {
        let (size, stored, outgoing): (i64, i64, bool) = self.db.query_row(
            "SELECT file_size, stored, outgoing FROM messages WHERE id = ?1 AND file_size IS NOT NULL",
            [message],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        Ok((size.unsigned_abs(), stored.unsigned_abs(), outgoing))
    }

    /// Our link keys with our static key number `index`, newest first.
    /// Message 1 of a contact link over a relay room (§15.3), as its initiator.
    pub(crate) fn start_link(&self, contact: ContactId) -> Result<(Initiator, Vec<u8>), DeviceError> {
        let peer = self.peer(contact)?;
        let me = self.own()?.session.identity.public();
        let tag_key = TagKey::derive(&peer.psk, &me, &peer.identity)?;
        let tag = tag_key.tag(epoch_at((now_ms() / 1000) as u64), &random::array()?);
        Ok(Initiator::start(&self.local_keys(0)?, &remote(&peer), &tag)?)
    }

    /// Message 3, from the responder's message 2: the link session.
    pub(crate) fn finish_link(&self, initiator: Initiator, frame: &[u8]) -> Result<(Session, Vec<u8>), DeviceError> {
        let (established, third) = initiator.finish(&self.local_keys(0)?, frame, &[])?;
        Ok((established.session, third))
    }

    /// Message 2, from the initiator's message 1.
    pub(crate) fn answer_link(&self, contact: ContactId, frame: &[u8]) -> Result<(Responder, Vec<u8>), DeviceError> {
        let peer = self.peer(contact)?;
        // Our static key the initiator used may be one of our older ones.
        for index in 0..self.own()?.static_keys.len() {
            if let Ok(answer) = Responder::respond(&self.local_keys(index)?, &remote(&peer), frame, &[]) {
                return Ok(answer);
            }
        }
        Err(DeviceError::NoSuch)
    }

    fn local_keys(&self, index: usize) -> Result<LocalKeys, DeviceError> {
        let own = self.own()?;
        let (_, key) = own.static_keys.get(index).ok_or(DeviceError::NoSuch)?;
        Ok(LocalKeys {
            identity: own.session.identity.public(),
            static_kem: DecapsulationKey::from_seed(key.seed().clone())?,
        })
    }

    fn peer(&self, contact: ContactId) -> Result<Peer, DeviceError> {
        let (identity, static_key, psk, blocked): (Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>, bool) = self
            .db
            .query_row(
                "SELECT identity, static_key, psk, blocked FROM contacts WHERE id = ?1",
                [contact],
                |row| Ok((row.get(0)?, row.get(1)?, Zeroizing::new(row.get(2)?), row.get(3)?)),
            )
            .optional()?
            .ok_or(DeviceError::NoSuch)?;
        if blocked {
            return Err(DeviceError::Blocked);
        }
        Ok(Peer {
            identity: PublicIdentity::from_bytes(identity.try_into().map_err(|_| DeviceError::NoSuch)?),
            static_key: EncapsulationKey::from_bytes(&static_key)?,
            psk: SecretBytes::from_slice(&psk)?,
        })
    }
}

fn remote(peer: &Peer) -> RemoteKeys {
    RemoteKeys {
        identity: peer.identity,
        static_kem: peer.static_key.clone(),
        link_psk: peer.psk.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mailbox::tests::{connect, pair},
        testing::Server,
    };

    /// Passes the frames each sends to the other until both are done, as a relay room would.
    fn relay(a: &mut Device, b: &mut Device, room: &RoomId) -> (Vec<Event>, Vec<Event>) {
        let (mut events_a, mut events_b) = (Vec::new(), Vec::new());
        let mut to_b = a.relay_ready(room).unwrap().send;
        let mut to_a = b.relay_ready(room).unwrap().send;
        let (mut done_a, mut done_b) = (false, false);
        while !(to_a.is_empty() && to_b.is_empty()) && !(done_a && done_b) {
            for frame in std::mem::take(&mut to_b) {
                let step = b.relay_frame(room, &frame).unwrap();
                to_a.extend(step.send);
                events_b.extend(step.events);
                done_b |= step.done;
            }
            for frame in std::mem::take(&mut to_a) {
                let step = a.relay_frame(room, &frame).unwrap();
                to_b.extend(step.send);
                events_a.extend(step.events);
                done_a |= step.done;
            }
        }
        (events_a, events_b)
    }

    #[test]
    fn a_file_goes_across_the_relay_and_rests_on_no_server() {
        let server = Server::new();
        let ((dir_a, mut ayla), (dir_b, mut berk), to_berk, to_ayla) = pair(&server);
        // 40 chunks: more than one round of 32 requested at once.
        let bytes: Vec<u8> = (0..40 * CHUNK_LEN - 100).map(|i| (i * 31 % 251) as u8).collect();
        let sent = ayla
            .send_file(&server, to_berk, &bytes, "application/octet-stream", "GIZLI-DOSYA.bin")
            .unwrap();
        let events = connect(&server, &mut berk);
        assert!(events.contains(&Event::RelayWanted), "{events:?}");
        let offered = berk.messages(to_ayla).unwrap()[0].clone();
        assert_eq!(offered.file.as_ref().unwrap().name, "GIZLI-DOSYA.bin");
        assert_eq!(offered.file.as_ref().unwrap().stored, 0);

        let (rooms_a, rooms_b) = (ayla.relays().unwrap(), berk.relays().unwrap());
        assert_eq!(rooms_a.len(), 1);
        assert_eq!(rooms_b.len(), 1);
        assert_eq!(rooms_a[0].room, rooms_b[0].room);
        // The sender waits up to three hours in the room, the receiver a minute.
        assert_eq!(&rooms_a[0].join[rooms_a[0].join.len() - 2..], &180u16.to_be_bytes());
        assert_eq!(&rooms_b[0].join[rooms_b[0].join.len() - 2..], &1u16.to_be_bytes());

        let (events_a, events_b) = relay(&mut ayla, &mut berk, &rooms_a[0].room);
        assert!(events_b.contains(&Event::FileReceived {
            contact: to_ayla,
            message: offered.id
        }));
        assert!(events_a.contains(&Event::MessageDelivered {
            contact: to_berk,
            message: sent
        }));
        assert_eq!(&berk.read_file(offered.id).unwrap()[..], &bytes[..]);
        assert!(ayla.messages(to_berk).unwrap()[0].delivered);
        assert!(ayla.relays().unwrap().is_empty() && berk.relays().unwrap().is_empty());

        // Neither the server nor either disk holds the content in clear.
        let probe = &bytes[CHUNK_LEN..CHUNK_LEN + 64];
        assert!(
            !server
                .service
                .borrow()
                .store_dump()
                .iter()
                .any(|v| v.windows(64).any(|w| w == probe))
        );
        for dir in [&dir_a, &dir_b] {
            for entry in walk(dir.path()) {
                let content = std::fs::read(&entry).unwrap();
                assert!(!content.windows(64).any(|w| w == probe), "{entry:?}");
                assert!(!content.windows(15).any(|w| w == b"GIZLI-DOSYA.bin"), "{entry:?}");
            }
        }
    }

    #[test]
    fn a_file_not_across_in_three_hours_is_not_sent() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        ayla.send_file(&server, to_berk, b"late", "text/plain", "late.txt")
            .unwrap();
        connect(&server, &mut berk);
        let later = now_ms() + WINDOW_MS + 1;
        assert!(ayla.relays_at(later).unwrap().is_empty());
        assert!(berk.relays_at(later).unwrap().is_empty());
        assert!(ayla.messages(to_berk).unwrap()[0].failed);
        assert!(berk.messages(to_ayla).unwrap()[0].failed);
        assert!(berk.read_file(berk.messages(to_ayla).unwrap()[0].id).is_err());
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(walk(&path));
            } else {
                files.push(path);
            }
        }
        files
    }
}
