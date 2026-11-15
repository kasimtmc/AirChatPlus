//! Groups by mail (protocol §16): AirChat's groups (§9), whose updates and messages travel as mail.
//!
//! Each piece of group mail goes to one member, sealed under an epoch key and deposited at the
//! member's server with the member's delivery key for the group. A member being added gets its
//! first update in mail from the admin, its contact. Members answer what they store with a signed
//! *received*, so a sender sees who has its message.
//!
//! Files in groups are in [`crate::group_files`]. Not yet: members on other servers.

use airchat_protocol::{
    account::Action,
    chat::ChatMessage,
    crypto::{SecretBytes, random},
    group::{self, Content, GroupId, Member, Message, Role, Roster, Update},
    identity::PublicIdentity,
    mail::{self, MAIL_PART_LEN},
};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::{
    account::{ClientError, Transport},
    device::{Device, DeviceError, now_ms},
    mailbox::{ContactId, Event, FileInfo, deposit, lookup},
};

pub type GroupRow = i64;
pub type GroupMessageRow = i64;

const DAY_MS: i64 = 86_400_000;
/// What waits for a member, and the epochs behind the newest, are kept this long: mail may wait 7
/// days at a server (§14.5), and a day more covers clocks and connections.
const KEEP_MS: i64 = 8 * DAY_MS;
/// A group delivery key replaced after a removal still opens the server this long (§16.2).
const OLD_KEY_MS: i64 = 3600 * 1000;
/// Group mail no epoch held opens is kept this long, and at most this many pieces (§16.3).
const HOLD_MS: i64 = DAY_MS;
const MAX_HELD: i64 = 256;
const MAX_TEXT: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: GroupRow,
    pub name: String,
    pub members: Vec<GroupMember>,
    /// Left, removed, or ended: the history stays, nothing more comes or goes.
    pub gone: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub address: String,
    pub admin: bool,
    pub me: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMessage {
    pub id: GroupMessageRow,
    pub sender: String,
    pub outgoing: bool,
    /// The sender left the group; `text` is empty.
    pub left: bool,
    pub text: String,
    pub sent_at: i64,
    pub stored_at: i64,
    /// Members that said they have it, for one of ours.
    pub received_by: Vec<String>,
    /// For a file (§16.4): what it is and how much of it is here.
    pub file: Option<FileInfo>,
    /// A file not delivered, or no longer to be had, within the 7 days (§18).
    pub failed: bool,
}

/// Bytes read from the database that are secret.
type Secret = Zeroizing<Vec<u8>>;
/// An epoch whose tags group mail may carry: group, group id, epoch, epoch key.
type HeldEpoch = (GroupRow, Vec<u8>, u64, Secret);
/// Group mail waiting: row, group, epoch, member, record.
type Queued = (i64, GroupRow, u64, Vec<u8>, Secret);

/// One epoch the device holds.
pub(crate) struct Epoch {
    pub(crate) epoch: u64,
    pub(crate) key: SecretBytes<32>,
    pub(crate) roster: Roster,
}

impl Device {
    /// Makes a group of us, its admin, and `contacts`, and sends each its first update.
    pub fn create_group(
        &mut self,
        transport: &dyn Transport,
        name: &str,
        contacts: &[ContactId],
    ) -> Result<GroupRow, DeviceError> {
        let mut members = vec![self.own_member(Role::Admin, &SecretBytes::zeroed())?];
        for contact in contacts {
            members.push(self.contact_member(*contact)?);
        }
        let group_id = random::array::<16>()?;
        let delivery_key = SecretBytes::<32>::random()?;
        members[0].presence_key = delivery_key.clone();
        let roster = Roster::new(group_id, 0, name, members)?;
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO groups (group_id, name, delivery_key, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![&group_id[..], name, &delivery_key.expose()[..], now_ms()],
        )?;
        let group = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO group_keys (delivery_key) VALUES (?1)",
            [&delivery_key.expose()[..]],
        )?;
        tx.commit()?;
        self.start_epoch(group, None, roster)?;
        let _ = self.publish(transport);
        let _ = self.flush(transport);
        Ok(group)
    }

    /// Adds a contact to a group we are an admin of, with a new epoch.
    pub fn add_to_group(
        &mut self,
        transport: &dyn Transport,
        group: GroupRow,
        contact: ContactId,
    ) -> Result<(), DeviceError> {
        let newest = self.newest_epoch(group)?;
        self.check_admin(&newest.roster)?;
        let member = self.contact_member(contact)?;
        if newest.roster.member(&member.identity).is_some() {
            return Err(DeviceError::AlreadyContact);
        }
        let mut members = self.refreshed(transport, &newest.roster)?;
        members.push(member);
        let roster = Roster::new(newest.roster.group_id, newest.epoch + 1, &newest.roster.name, members)?;
        self.start_epoch(group, Some(&newest), roster)?;
        let _ = self.flush(transport);
        Ok(())
    }

    /// Removes a member, by address, from a group we are an admin of, with a new epoch.
    pub fn remove_from_group(
        &mut self,
        transport: &dyn Transport,
        group: GroupRow,
        address: &str,
    ) -> Result<(), DeviceError> {
        let newest = self.newest_epoch(group)?;
        self.check_admin(&newest.roster)?;
        let me = self.own()?.session.identity.public();
        let gone = newest
            .roster
            .members()
            .iter()
            .find(|m| m.name == address && m.identity != me)
            .ok_or(DeviceError::NoSuch)?
            .identity;
        let members = self
            .refreshed(transport, &newest.roster)?
            .into_iter()
            .filter(|m| m.identity != gone)
            .collect();
        let roster = Roster::new(newest.roster.group_id, newest.epoch + 1, &newest.roster.name, members)?;
        self.start_epoch(group, Some(&newest), roster)?;
        let _ = self.flush(transport);
        Ok(())
    }

    /// Makes a member an admin, or no longer one, in a group we are an admin of, with a new epoch.
    /// A roster always keeps an admin.
    pub fn set_admin(
        &mut self,
        transport: &dyn Transport,
        group: GroupRow,
        address: &str,
        admin: bool,
    ) -> Result<(), DeviceError> {
        let newest = self.newest_epoch(group)?;
        self.check_admin(&newest.roster)?;
        if !newest.roster.members().iter().any(|m| m.name == address) {
            return Err(DeviceError::NoSuch);
        }
        let role = if admin { Role::Admin } else { Role::Member };
        let members = self
            .refreshed(transport, &newest.roster)?
            .into_iter()
            .map(|mut m| {
                if m.name == address {
                    m.role = role;
                }
                m
            })
            .collect();
        let roster = Roster::new(newest.roster.group_id, newest.epoch + 1, &newest.roster.name, members)?;
        self.start_epoch(group, Some(&newest), roster)?;
        let _ = self.flush(transport);
        Ok(())
    }

    /// Leaves a group (§16.3): the members are told, and the group's keys go once that is sent.
    /// The last admin of a larger group first hands the group to another member, leaving with
    /// the same update.
    pub fn leave_group(&mut self, transport: &dyn Transport, group: GroupRow) -> Result<(), DeviceError> {
        let newest = self.newest_epoch(group)?;
        let me = self.own()?.session.identity.public();
        let admins = newest.roster.members().iter().filter(|m| m.role == Role::Admin).count();
        let others: Vec<&Member> = newest.roster.members().iter().filter(|m| m.identity != me).collect();
        if newest.roster.is_admin(&me) && admins == 1 && others.len() >= group::MIN_MEMBERS {
            // Members are sorted by identity key: the first other one has the smallest (§9.2).
            let heir = others[0].identity;
            let members = self
                .refreshed(transport, &newest.roster)?
                .into_iter()
                .filter(|m| m.identity != me)
                .map(|mut m| {
                    if m.identity == heir {
                        m.role = Role::Admin;
                    }
                    m
                })
                .collect();
            let roster = Roster::new(newest.roster.group_id, newest.epoch + 1, &newest.roster.name, members)?;
            self.start_epoch(group, Some(&newest), roster)?;
        } else {
            self.send_content(group, &newest, &Content::Leaving, None)?;
        }
        self.db.execute("UPDATE groups SET gone = 1 WHERE id = ?1", [group])?;
        let _ = self.flush(transport);
        Ok(())
    }

    /// Deletes a group we are an admin of, for every member (§9.2): its messages go here at once,
    /// its keys once the deletion is sent.
    pub fn delete_group(&mut self, transport: &dyn Transport, group: GroupRow) -> Result<(), DeviceError> {
        let newest = self.newest_epoch(group)?;
        self.check_admin(&newest.roster)?;
        self.send_content(group, &newest, &Content::Deleted, None)?;
        self.forget_group(group)?;
        let _ = self.flush(transport);
        Ok(())
    }

    /// Sends a text to every member, kept as ours.
    pub fn send_group_text(
        &mut self,
        transport: &dyn Transport,
        group: GroupRow,
        text: &str,
    ) -> Result<GroupMessageRow, DeviceError> {
        if text.is_empty() || text.len() > MAX_TEXT {
            return Err(DeviceError::InvalidMessage);
        }
        let newest = self.newest_epoch(group)?;
        let message_id = random::array::<16>()?;
        let content = Content::Text(Zeroizing::new(text.to_owned()));
        let sent_at = self.send_content_as(group, &newest, &content, None, Some(message_id))?;
        let own = self.own()?;
        let address = format!("{}@{}", own.session.name, own.session.server);
        self.db.execute(
            "INSERT INTO group_messages (group_row, message_id, sender, outgoing, kind, text, sent_at, stored_at, epoch)
             VALUES (?1, ?2, ?3, 1, 0, ?4, ?5, ?5, ?6)",
            params![group, &message_id[..], address, text, sent_at, sql(newest.epoch)],
        )?;
        let row = self.db.last_insert_rowid();
        let _ = self.flush(transport);
        Ok(row)
    }

    pub fn groups(&self) -> Result<Vec<Group>, DeviceError> {
        let rows: Vec<(GroupRow, String, bool)> = {
            let mut statement = self
                .db
                .prepare("SELECT id, name, gone FROM groups WHERE deleted_at IS NULL ORDER BY id")?;
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<Result<_, _>>()?
        };
        let me = self.own()?.session.identity.public();
        let mut groups = Vec::new();
        for (id, name, gone) in rows {
            let members = match self.newest_epoch(id) {
                Ok(newest) if !gone => newest
                    .roster
                    .members()
                    .iter()
                    .map(|m| GroupMember {
                        address: m.name.clone(),
                        admin: m.role == Role::Admin,
                        me: m.identity == me,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            groups.push(Group {
                id,
                name,
                members,
                gone,
            });
        }
        Ok(groups)
    }

    /// A group's conversation, in the order this device stored it.
    pub fn group_messages(&self, group: GroupRow) -> Result<Vec<GroupMessage>, DeviceError> {
        let mut statement = self.db.prepare(
            "SELECT id, sender, outgoing, kind, text, sent_at, stored_at, file_size, file_name, mime, stored, failed
             FROM group_messages WHERE group_row = ?1 ORDER BY id",
        )?;
        let mut messages: Vec<GroupMessage> = statement
            .query_map([group], |row| {
                Ok(GroupMessage {
                    id: row.get(0)?,
                    sender: row.get(1)?,
                    outgoing: row.get(2)?,
                    left: row.get::<_, i64>(3)? == 1,
                    text: row.get(4)?,
                    sent_at: row.get(5)?,
                    stored_at: row.get(6)?,
                    received_by: Vec::new(),
                    file: match row.get::<_, Option<i64>>(7)? {
                        Some(size) => Some(FileInfo {
                            name: row.get(8)?,
                            mime: row.get(9)?,
                            size: size.unsigned_abs(),
                            stored: row.get::<_, i64>(10)?.unsigned_abs(),
                        }),
                        None => None,
                    },
                    failed: row.get(11)?,
                })
            })?
            .collect::<Result<_, _>>()?;
        let mut receipts = self
            .db
            .prepare("SELECT member FROM group_receipts WHERE message = ?1 ORDER BY member")?;
        for message in messages.iter_mut().filter(|m| m.outgoing) {
            message.received_by = receipts
                .query_map([message.id], |row| row.get(0))?
                .collect::<Result<_, _>>()?;
        }
        Ok(messages)
    }

    /// Group mail for us, if its tag is one of an epoch we hold (§16.3): `None` if it is not.
    pub(crate) fn take_group_mail(&mut self, bytes: &[u8]) -> Result<Option<Vec<Event>>, DeviceError> {
        let held: Vec<HeldEpoch> = {
            let mut statement = self.db.prepare(
                "SELECT g.id, g.group_id, e.epoch, e.epoch_key FROM group_epochs e JOIN groups g ON g.id = e.group_row
                 WHERE g.gone = 0",
            )?;
            statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get::<_, i64>(2)?.unsigned_abs(),
                        Zeroizing::new(row.get(3)?),
                    ))
                })?
                .collect::<Result<_, _>>()?
        };
        for (group, group_id, epoch, key) in held {
            let group_id: GroupId = array(&group_id)?;
            let key = SecretBytes::from_slice(&key)?;
            if !mail::group_tag_key(&key, &group_id, epoch).is_ok_and(|tag_key| mail::tag_matches(&tag_key, bytes)) {
                continue;
            }
            let Ok(record) = mail::open_group(&key, &group_id, epoch, bytes) else {
                return Ok(Some(Vec::new()));
            };
            let events = match ChatMessage::decode(&record) {
                Ok(Some(ChatMessage::GroupMessage(message))) => self.take_group_message(group, epoch, &message)?,
                Ok(Some(ChatMessage::UpdatePart {
                    update_id,
                    index,
                    count,
                    data,
                })) => self.take_update_part(update_id, index, count, &data)?,
                _ => Vec::new(),
            };
            return Ok(Some(events));
        }
        Ok(None)
    }

    /// A part of an update, from group mail or a contact's (§16.3); the update once all are here.
    pub(crate) fn take_update_part(
        &mut self,
        update_id: [u8; 16],
        index: u16,
        count: u16,
        data: &[u8],
    ) -> Result<Vec<Event>, DeviceError> {
        self.db.execute(
            "INSERT OR IGNORE INTO update_parts (update_id, idx, count, data, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&update_id[..], index, count, data, now_ms()],
        )?;
        let parts: Vec<Vec<u8>> = {
            let mut statement = self
                .db
                .prepare("SELECT data FROM update_parts WHERE update_id = ?1 AND count = ?2 ORDER BY idx")?;
            statement
                .query_map(params![&update_id[..], count], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        if parts.len() < usize::from(count) {
            return Ok(Vec::new());
        }
        self.db
            .execute("DELETE FROM update_parts WHERE update_id = ?1", [&update_id[..]])?;
        let update = parts.concat();
        if group::update_id(&update) != update_id {
            return Ok(Vec::new());
        }
        self.take_update(&update)
    }

    /// Sends what waits for group members, sealed under the epoch each piece belongs to. A member
    /// whose delivery key we do not know yet, or whose server refuses it now, keeps its mail.
    pub(crate) fn flush_groups(&mut self, transport: &dyn Transport) -> Result<(), DeviceError> {
        let own = self.own()?;
        let own_server = own.session.server.clone();
        let now = now_ms();
        self.db
            .execute("DELETE FROM group_outbox WHERE created_at < ?1", [now - KEEP_MS])?;
        let queued: Vec<Queued> = {
            let mut statement = self
                .db
                .prepare("SELECT id, group_row, epoch, member, record FROM group_outbox ORDER BY id")?;
            statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get::<_, i64>(2)?.unsigned_abs(),
                        row.get(3)?,
                        Zeroizing::new(row.get(4)?),
                    ))
                })?
                .collect::<Result<_, _>>()?
        };
        for (id, group, epoch, member, record) in queued {
            let Some(held) = self.epoch(group, epoch)? else {
                self.db.execute("DELETE FROM group_outbox WHERE id = ?1", [id])?;
                continue;
            };
            let identity = PublicIdentity::from_bytes(array(&member)?);
            let Some(address) = held.roster.member(&identity).map(|m| m.name.clone()) else {
                self.db.execute("DELETE FROM group_outbox WHERE id = ?1", [id])?;
                continue;
            };
            let (Some(delivery_key), Some((name, server))) =
                (self.member_key(group, &identity)?, address.split_once('@'))
            else {
                continue;
            };
            if server != own_server {
                continue;
            }
            let sealed = mail::seal_group(&held.key, &held.roster.group_id, epoch, &record)?;
            match deposit(transport, name, &delivery_key, sealed) {
                Ok(()) => {
                    self.db.execute("DELETE FROM group_outbox WHERE id = ?1", [id])?;
                }
                // Its key is changing, or it left: try again later.
                Err(DeviceError::Client(ClientError::Refused)) => {}
                Err(error) => return Err(error),
            }
        }
        // A group we left goes once what we had to say is sent.
        let drained: Vec<GroupRow> = {
            let mut statement = self.db.prepare(
                "SELECT id FROM groups WHERE gone = 1 AND id NOT IN (SELECT group_row FROM group_outbox)
                 AND id IN (SELECT group_row FROM group_epochs)",
            )?;
            statement.query_map([], |row| row.get(0))?.collect::<Result<_, _>>()?
        };
        for group in drained {
            self.drop_keys(group)?;
        }
        Ok(())
    }

    /// Adds and removes our group delivery keys at the server (§16.2).
    pub(crate) fn publish_group_keys(&mut self, transport: &dyn Transport) -> Result<(), DeviceError> {
        let now = now_ms();
        let keys: Vec<(Zeroizing<Vec<u8>>, bool, Option<i64>)> = {
            let mut statement = self
                .db
                .prepare("SELECT delivery_key, added, remove_at FROM group_keys")?;
            statement
                .query_map([], |row| Ok((Zeroizing::new(row.get(0)?), row.get(1)?, row.get(2)?)))?
                .collect::<Result<_, _>>()?
        };
        for (key, added, remove_at) in keys {
            let hash = mail::delivery_key_hash(&SecretBytes::from_slice(&key)?);
            match remove_at {
                Some(at) if at <= now => {
                    if added {
                        self.own()?.session.act(transport, Action::RemoveDeliveryKey { hash })?;
                    }
                    self.db
                        .execute("DELETE FROM group_keys WHERE delivery_key = ?1", [&key[..]])?;
                }
                None if !added => {
                    self.own()?.session.act(transport, Action::AddDeliveryKey { hash })?;
                    self.db
                        .execute("UPDATE group_keys SET added = 1 WHERE delivery_key = ?1", [&key[..]])?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Forgets epochs replaced long enough ago, and parts of updates that never came whole.
    pub(crate) fn forget_group_keys(&mut self, now: i64) -> Result<(), DeviceError> {
        self.db.execute(
            "DELETE FROM group_epochs WHERE superseded_at IS NOT NULL AND superseded_at < ?1",
            [now - KEEP_MS],
        )?;
        self.db
            .execute("DELETE FROM update_parts WHERE received_at < ?1", [now - KEEP_MS])?;
        // A deleted group is remembered as long as its updates may wait at the server (§16.3).
        self.db
            .execute("DELETE FROM groups WHERE deleted_at < ?1", [now - KEEP_MS])?;
        Ok(())
    }

    /// An update whole (§9.2): a group we are added to, a new epoch, or our removal.
    fn take_update(&mut self, bytes: &[u8]) -> Result<Vec<Event>, DeviceError> {
        let Ok(update) = Update::read(bytes) else {
            return Ok(Vec::new());
        };
        let update_id = group::update_id(bytes);
        let me = self.own()?.session.identity.public();
        let known: Option<(GroupRow, bool, i64, Option<i64>)> = self
            .db
            .query_row(
                "SELECT id, gone, epoch, deleted_at FROM groups WHERE group_id = ?1",
                [&update.group_id[..]],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        // A deleted group does not come back (§9.2).
        if known.is_some_and(|(.., deleted)| deleted.is_some()) {
            return Ok(Vec::new());
        }
        // Being added, or added again after we left or were removed: by a contact, an admin in the
        // roster, with an epoch newer than any we held (else it is an old update replayed).
        if known.is_none_or(|(_, gone, ..)| gone) {
            if known.is_some_and(|(_, _, held, _)| sql(update.epoch) <= held) {
                return Ok(Vec::new());
            }
            let by_contact: Option<bool> = self
                .db
                .query_row(
                    "SELECT blocked FROM contacts WHERE identity = ?1",
                    [&update.signer.as_bytes()[..]],
                    |row| row.get(0),
                )
                .optional()?;
            if by_contact != Some(false) || !update.addresses(&me) {
                return Ok(Vec::new());
            }
            let Some(opened) = self.open_update(&update, &me) else {
                return Ok(Vec::new());
            };
            if !opened.roster.is_admin(&update.signer) {
                return Ok(Vec::new());
            }
            let delivery_key = SecretBytes::<32>::random()?;
            if let Some((group, ..)) = known {
                // Whatever was left of before (a leave still being sent) goes.
                self.drop_keys(group)?;
            }
            let tx = self.db.transaction()?;
            let group = match known {
                Some((group, ..)) => {
                    tx.execute(
                        "UPDATE groups SET gone = 0, delivery_key = ?2 WHERE id = ?1",
                        params![group, &delivery_key.expose()[..]],
                    )?;
                    group
                }
                None => {
                    tx.execute(
                        "INSERT INTO groups (group_id, name, delivery_key, created_at) VALUES (?1, ?2, ?3, ?4)",
                        params![
                            &update.group_id[..],
                            opened.roster.name,
                            &delivery_key.expose()[..],
                            now_ms()
                        ],
                    )?;
                    tx.last_insert_rowid()
                }
            };
            tx.execute(
                "INSERT INTO group_keys (delivery_key) VALUES (?1)",
                [&delivery_key.expose()[..]],
            )?;
            tx.commit()?;
            let epoch = self.keep_epoch(group, opened.epoch_key, opened.roster, update_id, false)?;
            self.send_content(
                group,
                &epoch,
                &Content::DeliveryKey(Zeroizing::new(*delivery_key.expose())),
                None,
            )?;
            return Ok(vec![Event::GroupJoined { group }]);
        }
        let Some((group, ..)) = known else {
            return Ok(Vec::new());
        };
        let Ok(newest) = self.newest_epoch(group) else {
            return Ok(Vec::new());
        };
        if update.epoch == newest.epoch {
            return self.take_rival_update(group, &update, update_id, newest);
        }
        if update.epoch < newest.epoch || !newest.roster.is_admin(&update.signer) {
            return Ok(Vec::new());
        }
        if !update.addresses(&me) {
            self.db.execute("UPDATE groups SET gone = 1 WHERE id = ?1", [group])?;
            self.drop_keys(group)?;
            return Ok(vec![Event::GroupLeft { group }]);
        }
        let Some(opened) = self.open_update(&update, &me) else {
            return Ok(Vec::new());
        };
        let removed = newest
            .roster
            .members()
            .iter()
            .any(|m| opened.roster.member(&m.identity).is_none());
        let epoch = self.keep_epoch(group, opened.epoch_key, opened.roster, update_id, false)?;
        if removed {
            self.renew_delivery_key(group, &epoch)?;
        } else {
            self.tell_delivery_key(group, &epoch)?;
        }
        Ok(vec![Event::GroupChanged { group }])
    }

    /// Another update of the epoch we hold (§9.2): the one with the smaller update id is the
    /// group's. Taking it replaces the epoch's key and roster; our own messages of the epoch are
    /// sealed afresh; and if the update set aside was ours, its change is made again on top.
    fn take_rival_update(
        &mut self,
        group: GroupRow,
        update: &Update,
        update_id: [u8; 16],
        held: Epoch,
    ) -> Result<Vec<Event>, DeviceError> {
        let (held_id, ours): (Option<Vec<u8>>, bool) = self.db.query_row(
            "SELECT update_id, ours FROM group_epochs WHERE group_row = ?1 AND epoch = ?2",
            params![group, sql(held.epoch)],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let smaller = held_id.is_some_and(|held_id| update_id[..] < held_id[..]);
        // Its signer must be an admin of the epoch before, which this device holds.
        let previous = match held.epoch.checked_sub(1) {
            Some(epoch) => self.epoch(group, epoch)?,
            None => None,
        };
        let Some(previous) = previous.filter(|p| smaller && p.roster.is_admin(&update.signer)) else {
            return Ok(Vec::new());
        };
        let me = self.own()?.session.identity.public();
        if !update.addresses(&me) {
            self.db.execute("UPDATE groups SET gone = 1 WHERE id = ?1", [group])?;
            self.drop_keys(group)?;
            return Ok(vec![Event::GroupLeft { group }]);
        }
        let Some(opened) = self.open_update(update, &me) else {
            return Ok(Vec::new());
        };
        // What we queued under the key set aside would not open: seal it again.
        let stale: Vec<(i64, Vec<u8>)> = {
            let mut statement = self
                .db
                .prepare("SELECT id, record FROM group_outbox WHERE group_row = ?1 AND epoch = ?2")?;
            statement
                .query_map(params![group, sql(held.epoch)], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (id, record) in stale {
            if matches!(ChatMessage::decode(&record), Ok(Some(ChatMessage::GroupMessage(_)))) {
                self.db.execute("DELETE FROM group_outbox WHERE id = ?1", [id])?;
            }
        }
        let removed = previous
            .roster
            .members()
            .iter()
            .any(|m| opened.roster.member(&m.identity).is_none());
        let epoch = self.keep_epoch(group, opened.epoch_key, opened.roster, update_id, false)?;
        if removed {
            self.renew_delivery_key(group, &epoch)?;
        } else {
            self.tell_delivery_key(group, &epoch)?;
        }
        self.reseal_own(group, &epoch)?;
        if ours {
            self.redo(group, &previous.roster, &held.roster, &epoch)?;
        }
        Ok(vec![Event::GroupChanged { group }])
    }

    /// Our texts of an epoch whose key was replaced, sealed again with the same ids (§9.2).
    fn reseal_own(&mut self, group: GroupRow, epoch: &Epoch) -> Result<(), DeviceError> {
        let texts: Vec<(Vec<u8>, String)> = {
            let mut statement = self.db.prepare(
                "SELECT message_id, text FROM group_messages WHERE group_row = ?1 AND outgoing = 1 AND epoch = ?2
                 AND kind = 0",
            )?;
            statement
                .query_map(params![group, sql(epoch.epoch)], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<_, _>>()?
        };
        for (message_id, text) in texts {
            let content = Content::Text(Zeroizing::new(text));
            self.send_content_as(group, epoch, &content, None, Some(array(&message_id)?))?;
        }
        Ok(())
    }

    /// Our change that lost to another admin's, made again on the roster that stands (§9.2):
    /// members we added are added, those we removed removed, roles and the name we changed changed.
    fn redo(&mut self, group: GroupRow, before: &Roster, ours: &Roster, standing: &Epoch) -> Result<(), DeviceError> {
        let me = self.own()?.session.identity.public();
        if !standing.roster.is_admin(&me) {
            return Ok(());
        }
        let mut members = standing.roster.members().to_vec();
        for member in ours.members() {
            match before.member(&member.identity) {
                None if !members.iter().any(|m| m.identity == member.identity) => members.push(member.clone()),
                Some(was) if was.role != member.role => {
                    if let Some(m) = members.iter_mut().find(|m| m.identity == member.identity) {
                        m.role = member.role;
                    }
                }
                _ => {}
            }
        }
        members.retain(|m| before.member(&m.identity).is_none() || ours.member(&m.identity).is_some());
        let name = if ours.name != before.name {
            &ours.name
        } else {
            &standing.roster.name
        };
        let same = name == &standing.roster.name
            && members.len() == standing.roster.members().len()
            && members
                .iter()
                .all(|m| standing.roster.member(&m.identity).is_some_and(|s| s.role == m.role));
        if same {
            return Ok(());
        }
        let roster = Roster::new(standing.roster.group_id, standing.epoch + 1, name, members)?;
        self.start_epoch(group, Some(standing), roster)
    }

    /// Tells the members our delivery key for the group in this epoch (§16.2).
    fn tell_delivery_key(&mut self, group: GroupRow, epoch: &Epoch) -> Result<(), DeviceError> {
        let key: Zeroizing<Vec<u8>> = Zeroizing::new(self.db.query_row(
            "SELECT delivery_key FROM groups WHERE id = ?1",
            [group],
            |row| row.get(0),
        )?);
        let key = Zeroizing::new(array::<32>(&key)?);
        self.send_content(group, epoch, &Content::DeliveryKey(key), None)?;
        Ok(())
    }

    /// Keeps group mail no epoch held opens: it may be of an epoch whose update is still on its
    /// way, or of another update of the epoch (§16.3).
    pub(crate) fn hold_mail(&mut self, bytes: &[u8]) -> Result<(), DeviceError> {
        let now = now_ms();
        self.db.execute(
            "INSERT INTO held_mail (mail, received_at) VALUES (?1, ?2)",
            params![bytes, now],
        )?;
        self.db.execute(
            "DELETE FROM held_mail WHERE received_at < ?1
             OR id NOT IN (SELECT id FROM held_mail ORDER BY id DESC LIMIT ?2)",
            params![now - HOLD_MS, MAX_HELD],
        )?;
        Ok(())
    }

    /// Tries the held mail again, after an epoch came: what opens now is taken.
    pub(crate) fn retry_held_mail(&mut self) -> Result<Vec<Event>, DeviceError> {
        let mut events = Vec::new();
        loop {
            let held: Vec<(i64, Vec<u8>)> = {
                let mut statement = self.db.prepare("SELECT id, mail FROM held_mail ORDER BY id")?;
                statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect::<Result<_, _>>()?
            };
            let mut progress = false;
            for (id, mail) in held {
                if let Some(more) = self.take_group_mail(&mail)? {
                    self.db.execute("DELETE FROM held_mail WHERE id = ?1", [id])?;
                    events.extend(more);
                    progress = true;
                }
            }
            if !progress {
                return Ok(events);
            }
        }
    }

    /// A group message in group mail of `epoch` (§9.3, §16.3).
    fn take_group_message(&mut self, group: GroupRow, epoch: u64, bytes: &[u8]) -> Result<Vec<Event>, DeviceError> {
        let (Some(held), Ok(newest)) = (self.epoch(group, epoch)?, self.newest_epoch(group)) else {
            return Ok(Vec::new());
        };
        let Ok(message) = Message::read(bytes) else {
            return Ok(Vec::new());
        };
        let sender = message.sender;
        let me = self.own()?.session.identity.public();
        let Some(address) = held.roster.member(&sender).map(|m| m.name.clone()) else {
            return Ok(Vec::new());
        };
        // A late message counts only from someone still in the group (§9.3).
        if message.group_id != held.roster.group_id
            || message.epoch != epoch
            || sender == me
            || newest.roster.member(&sender).is_none()
        {
            return Ok(Vec::new());
        }
        let Ok((sent_at, content)) = message.open(&held.key) else {
            return Ok(Vec::new());
        };
        let held_roster = held.roster;
        let sent_at = i64::try_from(sent_at).unwrap_or(0);
        let mut events = Vec::new();
        match content {
            Content::Text(text) => {
                let inserted = self.db.execute(
                    "INSERT OR IGNORE INTO group_messages
                         (group_row, message_id, sender, outgoing, kind, text, sent_at, stored_at)
                     VALUES (?1, ?2, ?3, 0, 0, ?4, ?5, ?6)",
                    params![group, &message.message_id[..], address, &text[..], sent_at, now_ms()],
                )?;
                if inserted > 0 {
                    events.push(Event::GroupMessageReceived {
                        group,
                        message: self.db.last_insert_rowid(),
                    });
                }
                // Also for one already here: the answer may have been lost.
                self.send_content(group, &newest, &Content::Received(message.message_id), Some(sender))?;
            }
            Content::DeliveryKey(key) => {
                let held = self.member_key(group, &sender)?;
                if held.is_some_and(|held| held.expose() == &key[..]) {
                    return Ok(events);
                }
                self.db.execute(
                    "INSERT OR REPLACE INTO group_member_keys (group_row, identity, delivery_key) VALUES (?1, ?2, ?3)",
                    params![group, &sender.as_bytes()[..], &key[..]],
                )?;
                // Members added together know only the keys their roster had (§16.2).
                if newest.roster.is_admin(&me) {
                    let record = Zeroizing::new(
                        ChatMessage::GroupMessage(bytes.to_vec())
                            .encode()
                            .map_err(|_| DeviceError::InvalidMessage)?,
                    );
                    let others: Vec<PublicIdentity> = held_members(&held_roster)
                        .into_iter()
                        .filter(|m| *m != me && *m != sender)
                        .collect();
                    for member in others {
                        self.queue_group(group, epoch, &member, &record)?;
                    }
                }
            }
            Content::Received(message_id) => {
                let ours: Option<GroupMessageRow> = self
                    .db
                    .query_row(
                        "SELECT id FROM group_messages WHERE group_row = ?1 AND outgoing = 1 AND message_id = ?2",
                        params![group, &message_id[..]],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(ours) = ours {
                    let inserted = self.db.execute(
                        "INSERT OR IGNORE INTO group_receipts (message, member) VALUES (?1, ?2)",
                        params![ours, address],
                    )?;
                    if inserted > 0 {
                        events.push(Event::GroupMessageDelivered { group, message: ours });
                    }
                }
            }
            Content::Leaving => {
                let inserted = self.db.execute(
                    "INSERT OR IGNORE INTO group_messages
                         (group_row, message_id, sender, outgoing, kind, text, sent_at, stored_at)
                     VALUES (?1, ?2, ?3, 0, 1, '', ?4, ?5)",
                    params![group, &message.message_id[..], address, sent_at, now_ms()],
                )?;
                if inserted == 0 {
                    return Ok(events);
                }
                events.push(Event::GroupMessageReceived {
                    group,
                    message: self.db.last_insert_rowid(),
                });
                if newest.roster.members().len() <= group::MIN_MEMBERS {
                    // A group of two ends when the other leaves (§9.2).
                    self.db.execute("UPDATE groups SET gone = 1 WHERE id = ?1", [group])?;
                    self.drop_keys(group)?;
                } else if newest.roster.is_admin(&me) {
                    let members = newest
                        .roster
                        .members()
                        .iter()
                        .filter(|m| m.identity != sender)
                        .cloned()
                        .collect();
                    let roster = Roster::new(newest.roster.group_id, newest.epoch + 1, &newest.roster.name, members)?;
                    self.start_epoch(group, Some(&newest), roster)?;
                }
                events.push(Event::GroupChanged { group });
            }
            // Only an admin deletes a group, one still an admin as far as this device knows (§9.2).
            Content::Deleted if held_roster.is_admin(&sender) && newest.roster.is_admin(&sender) => {
                self.forget_group(group)?;
                self.drop_keys(group)?;
                events.push(Event::GroupDeleted { group });
            }
            Content::File(meta) => {
                if let Some(message) =
                    self.take_group_file(group, epoch, &address, &message.message_id, sent_at, &meta)?
                {
                    events.push(Event::GroupMessageReceived { group, message });
                }
                self.send_content(group, &newest, &Content::Received(message.message_id), Some(sender))?;
            }
            Content::FileDrop(drop) => events.extend(self.take_group_drop(group, &address, &drop)?),
            Content::GroupCall { invite, video } => {
                events.extend(self.take_group_call_invite(group, epoch, &invite, video)?)
            }
            Content::Deleted => {}
        }
        Ok(events)
    }

    /// Starts `roster`'s epoch, as its admin: a new key, the update sealed, its parts queued for
    /// the members of `previous` in group mail and for new members in their contact mail.
    fn start_epoch(
        &mut self,
        group: GroupRow,
        previous: Option<&Epoch>,
        mut roster: Roster,
    ) -> Result<(), DeviceError> {
        let me = self.own()?.session.identity.public();
        // Every member's delivery key we know goes in the roster (§16.1).
        let mut members = roster.members().to_vec();
        for member in &mut members {
            if let Some(key) = self.member_key(group, &member.identity)? {
                member.presence_key = key;
            }
        }
        roster = Roster::new(roster.group_id, roster.epoch, &roster.name, members)?;
        let epoch_key = SecretBytes::<32>::random()?;
        let update = group::seal_update(&roster, &epoch_key, &self.own()?.session.identity)?;
        let update_id = group::update_id(&update);
        let chunks: Vec<&[u8]> = update.chunks(MAIL_PART_LEN).collect();
        let count = u16::try_from(chunks.len()).map_err(|_| DeviceError::InvalidMessage)?;
        let parts: Vec<ChatMessage> = chunks
            .iter()
            .zip(0..)
            .map(|(data, index)| ChatMessage::UpdatePart {
                update_id,
                index,
                count,
                data: data.to_vec(),
            })
            .collect();
        let old_members: Vec<PublicIdentity> = previous
            .map(|p| p.roster.members().iter().map(|m| m.identity).collect())
            .unwrap_or_default();
        if let Some(previous) = previous {
            // Everyone of the previous epoch, the removed included, learns of it there.
            for member in old_members.iter().filter(|m| **m != me) {
                for part in &parts {
                    let record = Zeroizing::new(part.encode().map_err(|_| DeviceError::InvalidMessage)?);
                    self.queue_group(group, previous.epoch, member, &record)?;
                }
            }
        }
        for member in roster.members() {
            if member.identity == me || old_members.contains(&member.identity) {
                continue;
            }
            let contact: ContactId = self
                .db
                .query_row(
                    "SELECT id FROM contacts WHERE identity = ?1",
                    [&member.identity.as_bytes()[..]],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(DeviceError::NoSuch)?;
            for part in &parts {
                self.queue(contact, part)?;
            }
        }
        let removed = previous.is_some_and(|p| p.roster.members().iter().any(|m| roster.member(&m.identity).is_none()));
        if roster.member(&me).is_none() {
            // We left with this update: no key of the new epoch for us.
            return Ok(());
        }
        let epoch = self.keep_epoch(group, epoch_key, roster, update_id, true)?;
        if removed {
            self.renew_delivery_key(group, &epoch)?;
        }
        Ok(())
    }

    /// Keeps an epoch's key and roster as the newest, and what the roster says of delivery keys.
    fn keep_epoch(
        &mut self,
        group: GroupRow,
        key: SecretBytes<32>,
        roster: Roster,
        update_id: [u8; 16],
        ours: bool,
    ) -> Result<Epoch, DeviceError> {
        let tx = self.db.transaction()?;
        tx.execute(
            "UPDATE group_epochs SET superseded_at = ?2 WHERE group_row = ?1 AND superseded_at IS NULL AND epoch < ?3",
            params![group, now_ms(), sql(roster.epoch)],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO group_epochs (group_row, epoch, epoch_key, roster, update_id, ours)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                group,
                sql(roster.epoch),
                &key.expose()[..],
                &roster.encode()[..],
                &update_id[..],
                ours
            ],
        )?;
        tx.execute(
            "UPDATE groups SET name = ?2, epoch = max(epoch, ?3) WHERE id = ?1",
            params![group, roster.name, sql(roster.epoch)],
        )?;
        for member in roster.members() {
            if member.presence_key.expose().iter().any(|&b| b != 0) {
                tx.execute(
                    "INSERT OR IGNORE INTO group_member_keys (group_row, identity, delivery_key) VALUES (?1, ?2, ?3)",
                    params![
                        group,
                        &member.identity.as_bytes()[..],
                        &member.presence_key.expose()[..]
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(Epoch {
            epoch: roster.epoch,
            key,
            roster,
        })
    }

    /// After a removal: a new delivery key for the group, told to the members; the old one opens
    /// the server an hour more for mail on its way (§16.2).
    fn renew_delivery_key(&mut self, group: GroupRow, epoch: &Epoch) -> Result<(), DeviceError> {
        let key = SecretBytes::<32>::random()?;
        let tx = self.db.transaction()?;
        tx.execute(
            "UPDATE group_keys SET remove_at = ?2 WHERE delivery_key = (SELECT delivery_key FROM groups WHERE id = ?1)",
            params![group, now_ms() + OLD_KEY_MS],
        )?;
        tx.execute(
            "UPDATE groups SET delivery_key = ?2 WHERE id = ?1",
            params![group, &key.expose()[..]],
        )?;
        tx.execute("INSERT INTO group_keys (delivery_key) VALUES (?1)", [&key.expose()[..]])?;
        tx.commit()?;
        self.send_content(group, epoch, &Content::DeliveryKey(Zeroizing::new(*key.expose())), None)?;
        Ok(())
    }

    /// Seals `content` as our group message of `epoch` and queues it for one member, or all;
    /// returns when it was sent.
    pub(crate) fn send_content(
        &mut self,
        group: GroupRow,
        epoch: &Epoch,
        content: &Content,
        to: Option<PublicIdentity>,
    ) -> Result<i64, DeviceError> {
        self.send_content_as(group, epoch, content, to, None)
    }

    pub(crate) fn send_content_as(
        &mut self,
        group: GroupRow,
        epoch: &Epoch,
        content: &Content,
        to: Option<PublicIdentity>,
        message_id: Option<[u8; 16]>,
    ) -> Result<i64, DeviceError> {
        let identity = &self.own()?.session.identity;
        let me = identity.public();
        let message_id = match message_id {
            Some(id) => id,
            None => random::array::<16>()?,
        };
        let sent_at = now_ms();
        let sealed = group::seal_message(
            &epoch.roster.group_id,
            epoch.epoch,
            &epoch.key,
            &message_id,
            identity,
            u64::try_from(sent_at).unwrap_or(0),
            content,
        )?;
        let record = Zeroizing::new(
            ChatMessage::GroupMessage(sealed)
                .encode()
                .map_err(|_| DeviceError::InvalidMessage)?,
        );
        let members: Vec<PublicIdentity> = match to {
            Some(member) => vec![member],
            None => epoch
                .roster
                .members()
                .iter()
                .map(|m| m.identity)
                .filter(|m| *m != me)
                .collect(),
        };
        for member in &members {
            self.queue_group(group, epoch.epoch, member, &record)?;
        }
        Ok(sent_at)
    }

    fn queue_group(
        &mut self,
        group: GroupRow,
        epoch: u64,
        member: &PublicIdentity,
        record: &[u8],
    ) -> Result<(), DeviceError> {
        self.db.execute(
            "INSERT INTO group_outbox (group_row, epoch, member, record, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![group, sql(epoch), &member.as_bytes()[..], record, now_ms()],
        )?;
        Ok(())
    }

    /// A group deleted: its messages go at once; the group is remembered, out of sight, so that it
    /// does not come back.
    fn forget_group(&mut self, group: GroupRow) -> Result<(), DeviceError> {
        let files: Vec<i64> = {
            let mut statement = self
                .db
                .prepare("SELECT id FROM group_messages WHERE group_row = ?1 AND file_size IS NOT NULL")?;
            statement
                .query_map([group], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        for file in files {
            self.files.delete(-file)?;
        }
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM group_messages WHERE group_row = ?1", [group])?;
        tx.execute(
            "UPDATE groups SET gone = 1, deleted_at = ?2 WHERE id = ?1",
            params![group, now_ms()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Forgets a group's keys and what waits to be sent; its messages stay.
    fn drop_keys(&mut self, group: GroupRow) -> Result<(), DeviceError> {
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM group_epochs WHERE group_row = ?1", [group])?;
        tx.execute("DELETE FROM group_outbox WHERE group_row = ?1", [group])?;
        tx.execute("DELETE FROM group_member_keys WHERE group_row = ?1", [group])?;
        tx.execute(
            "UPDATE group_keys SET remove_at = ?2 WHERE delivery_key = (SELECT delivery_key FROM groups WHERE id = ?1)",
            params![group, now_ms()],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn open_update(&self, update: &Update, me: &PublicIdentity) -> Option<group::Opened> {
        // Sealed to whichever of our static keys the admin had (§6.9).
        self.own()
            .ok()?
            .static_keys
            .iter()
            .find_map(|(_, key)| update.open(me, key).ok())
    }

    pub(crate) fn newest_epoch(&self, group: GroupRow) -> Result<Epoch, DeviceError> {
        let epoch: Option<i64> = self.db.query_row(
            "SELECT max(epoch) FROM group_epochs WHERE group_row = ?1",
            [group],
            |row| row.get(0),
        )?;
        self.epoch(group, epoch.ok_or(DeviceError::NoSuch)?.unsigned_abs())?
            .ok_or(DeviceError::NoSuch)
    }

    pub(crate) fn epoch(&self, group: GroupRow, epoch: u64) -> Result<Option<Epoch>, DeviceError> {
        let row: Option<(Secret, Secret)> = self
            .db
            .query_row(
                "SELECT epoch_key, roster FROM group_epochs WHERE group_row = ?1 AND epoch = ?2",
                params![group, sql(epoch)],
                |row| Ok((Zeroizing::new(row.get(0)?), Zeroizing::new(row.get(1)?))),
            )
            .optional()?;
        let Some((key, roster)) = row else {
            return Ok(None);
        };
        Ok(Some(Epoch {
            epoch,
            key: SecretBytes::from_slice(&key)?,
            roster: Roster::decode(&roster)?,
        }))
    }

    fn member_key(&self, group: GroupRow, member: &PublicIdentity) -> Result<Option<SecretBytes<32>>, DeviceError> {
        let key: Option<Zeroizing<Vec<u8>>> = self
            .db
            .query_row(
                "SELECT delivery_key FROM group_member_keys WHERE group_row = ?1 AND identity = ?2",
                params![group, &member.as_bytes()[..]],
                |row| Ok(Zeroizing::new(row.get(0)?)),
            )
            .optional()?;
        Ok(match key {
            Some(key) => Some(SecretBytes::from_slice(&key)?),
            None => None,
        })
    }

    fn check_admin(&self, roster: &Roster) -> Result<(), DeviceError> {
        if roster.is_admin(&self.own()?.session.identity.public()) {
            Ok(())
        } else {
            Err(DeviceError::NotAdmin)
        }
    }

    /// Us as a roster has us: our newest static key and the address.
    fn own_member(&self, role: Role, delivery_key: &SecretBytes<32>) -> Result<Member, DeviceError> {
        let own = self.own()?;
        let (version, key) = own.static_keys.first().ok_or(DeviceError::NotSignedIn)?;
        Ok(Member {
            identity: own.session.identity.public(),
            static_kem: key.encapsulation_key().clone(),
            key_version: *version,
            presence_key: delivery_key.clone(),
            role,
            expires: 0,
            name: format!("{}@{}", own.session.name, own.session.server),
        })
    }

    fn contact_member(&self, contact: ContactId) -> Result<Member, DeviceError> {
        let (server, name, identity, version, key, blocked): (String, String, Vec<u8>, u32, Vec<u8>, bool) = self
            .db
            .query_row(
                "SELECT server, name, identity, static_version, static_key, blocked FROM contacts WHERE id = ?1",
                [contact],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or(DeviceError::NoSuch)?;
        if blocked {
            return Err(DeviceError::Blocked);
        }
        Ok(Member {
            identity: PublicIdentity::from_bytes(array(&identity)?),
            static_kem: airchat_protocol::crypto::kem::EncapsulationKey::from_bytes(&key)?,
            key_version: version,
            presence_key: SecretBytes::zeroed(),
            role: Role::Member,
            expires: 0,
            name: format!("{name}@{server}"),
        })
    }

    /// A roster's members with the newest static keys we can learn: ours, contacts', and others'
    /// from a lookup at our server; the update is sealed to them (§9.2).
    fn refreshed(&self, transport: &dyn Transport, roster: &Roster) -> Result<Vec<Member>, DeviceError> {
        let own = self.own()?;
        let me = own.session.identity.public();
        let mut members = Vec::new();
        for member in roster.members() {
            let mut member = member.clone();
            if member.identity == me {
                let (version, key) = own.static_keys.first().ok_or(DeviceError::NotSignedIn)?;
                member.static_kem = key.encapsulation_key().clone();
                member.key_version = *version;
            } else if let Some((version, key)) = self.contact_static_key(&member.identity)? {
                member.static_kem = key;
                member.key_version = version;
            } else if let Some((name, server)) = member.name.clone().split_once('@')
                && server == own.session.server
                && let Ok(peer) = lookup(transport, server, name)
                && peer.identity == member.identity
                && peer.static_key.version >= member.key_version
            {
                member.static_kem = peer.static_key.key;
                member.key_version = peer.static_key.version;
            }
            members.push(member);
        }
        Ok(members)
    }

    fn contact_static_key(
        &self,
        identity: &PublicIdentity,
    ) -> Result<Option<(u32, airchat_protocol::crypto::kem::EncapsulationKey)>, DeviceError> {
        let row: Option<(u32, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT static_version, static_key FROM contacts WHERE identity = ?1",
                [&identity.as_bytes()[..]],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((version, key)) => Some((
                version,
                airchat_protocol::crypto::kem::EncapsulationKey::from_bytes(&key)?,
            )),
            None => None,
        })
    }
}

fn held_members(roster: &Roster) -> Vec<PublicIdentity> {
    roster.members().iter().map(|m| m.identity).collect()
}

/// Epochs count up from 0; SQLite keeps them as its integers.
pub(crate) fn sql(epoch: u64) -> i64 {
    i64::try_from(epoch).unwrap_or(i64::MAX)
}

pub(crate) fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], DeviceError> {
    bytes.try_into().map_err(|_| DeviceError::NoSuch)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        mailbox::tests::{befriend, connect, device},
        testing::Server,
    };

    /// Everyone connects until nothing new comes.
    pub(crate) fn settle(server: &Server, devices: &mut [&mut Device]) -> Vec<Vec<Event>> {
        let mut events = vec![Vec::new(); devices.len()];
        for _ in 0..8 {
            for (device, events) in devices.iter_mut().zip(events.iter_mut()) {
                events.extend(connect(server, device));
            }
        }
        events
    }

    fn texts(device: &Device, group: GroupRow) -> Vec<(String, String)> {
        device
            .group_messages(group)
            .unwrap()
            .into_iter()
            .map(|m| (m.sender, if m.left { "<left>".into() } else { m.text }))
            .collect()
    }

    fn members(device: &Device, group: GroupRow) -> Vec<String> {
        let group = device.groups().unwrap().into_iter().find(|g| g.id == group).unwrap();
        let mut members: Vec<String> = group.members.into_iter().map(|m| m.address).collect();
        members.sort();
        members
    }

    const AYLA: &str = "ayla@chat.example.org";
    const BERK: &str = "berk@chat.example.org";
    const CEM: &str = "cem@chat.example.org";

    /// Ayla, the admin, makes a group with her contacts Berk and Cem, who are not each other's.
    pub(crate) fn group_of_three(server: &Server) -> ([(tempfile::TempDir, Device); 3], [GroupRow; 3], ContactId) {
        let (dir_a, mut ayla) = device(server, "ayla");
        let (dir_b, mut berk) = device(server, "berk");
        let (dir_c, mut cem) = device(server, "cem");
        let (berk_in_ayla, _) = befriend(server, &mut ayla, &mut berk);
        let (cem_in_ayla, _) = befriend(server, &mut ayla, &mut cem);
        let group = ayla.create_group(server, "Kamp", &[berk_in_ayla]).unwrap();
        ayla.add_to_group(server, group, cem_in_ayla).unwrap();
        let events = settle(server, &mut [&mut ayla, &mut berk, &mut cem]);
        let joined = |events: &[Event]| -> GroupRow {
            let joined: Vec<GroupRow> = events
                .iter()
                .filter_map(|e| match e {
                    Event::GroupJoined { group } => Some(*group),
                    _ => None,
                })
                .collect();
            assert_eq!(joined.len(), 1, "{events:?}");
            joined[0]
        };
        let (in_berk, in_cem) = (joined(&events[1]), joined(&events[2]));
        (
            [(dir_a, ayla), (dir_b, berk), (dir_c, cem)],
            [group, in_berk, in_cem],
            berk_in_ayla,
        )
    }

    #[test]
    fn a_group_of_three_talks_and_each_sender_sees_who_has_it() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        for (device, group) in [(&ayla, g_a), (&berk, g_b), (&cem, g_c)] {
            assert_eq!(members(device, group), [AYLA, BERK, CEM]);
            assert_eq!(device.groups().unwrap()[0].name, "Kamp");
        }
        // Berk and Cem are no contacts: they learnt each other's delivery key through Ayla.
        berk.send_group_text(&server, g_b, "selam").unwrap();
        cem.send_group_text(&server, g_c, "merhaba").unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        let mut at_ayla = texts(&ayla, g_a);
        at_ayla.sort();
        assert_eq!(
            at_ayla,
            [(BERK.to_owned(), "selam".to_owned()), (CEM.into(), "merhaba".into())]
        );
        assert!(texts(&cem, g_c).contains(&(BERK.to_owned(), "selam".to_owned())));
        assert!(texts(&berk, g_b).contains(&(CEM.to_owned(), "merhaba".to_owned())));
        let sent = &berk.group_messages(g_b).unwrap()[0];
        assert!(sent.outgoing);
        assert_eq!(sent.received_by, [AYLA, CEM]);
        // Nothing waits: every piece went.
        for device in [&ayla, &berk, &cem] {
            let waiting: i64 = device
                .db
                .query_row("SELECT count(*) FROM group_outbox", [], |row| row.get(0))
                .unwrap();
            assert_eq!(waiting, 0);
        }
    }

    #[test]
    fn a_removed_member_hears_no_more_and_the_others_go_on() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        ayla.remove_from_group(&server, g_a, CEM).unwrap();
        let events = settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(events[2].contains(&Event::GroupLeft { group: g_c }), "{:?}", events[2]);
        assert!(cem.groups().unwrap()[0].gone);
        assert!(events[1].contains(&Event::GroupChanged { group: g_b }));
        assert_eq!(members(&berk, g_b), [AYLA, BERK]);
        berk.send_group_text(&server, g_b, "sadece biz").unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert_eq!(texts(&ayla, g_a), [(BERK.to_owned(), "sadece biz".to_owned())]);
        assert!(texts(&cem, g_c).is_empty());
        assert!(matches!(
            cem.send_group_text(&server, g_c, "hâlâ burada mıyım"),
            Err(DeviceError::NoSuch)
        ));
        // Berk and Ayla made new group delivery keys; the old ones go after an hour.
        let renewing: i64 = berk
            .db
            .query_row(
                "SELECT count(*) FROM group_keys WHERE remove_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(renewing, 1);
    }

    #[test]
    fn a_member_that_leaves_is_removed_by_the_admin() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        berk.leave_group(&server, g_b).unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(berk.groups().unwrap()[0].gone);
        assert_eq!(texts(&ayla, g_a), [(BERK.to_owned(), "<left>".to_owned())]);
        assert_eq!(members(&ayla, g_a), [AYLA, CEM]);
        assert_eq!(members(&cem, g_c), [AYLA, CEM]);
        // Berk's keys are gone once its leaving was sent.
        let epochs: i64 = berk
            .db
            .query_row("SELECT count(*) FROM group_epochs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(epochs, 0);
    }

    #[test]
    fn the_last_admin_hands_the_group_on_when_leaving() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [_, g_b, g_c], _) = group_of_three(&server);
        ayla.leave_group(&server, 1).unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        let left = |device: &Device, group| device.groups().unwrap().into_iter().find(|g| g.id == group).unwrap();
        let berk_view = left(&berk, g_b);
        assert_eq!(members(&berk, g_b), [BERK, CEM]);
        assert_eq!(berk_view.members.iter().filter(|m| m.admin).count(), 1);
        assert_eq!(
            left(&cem, g_c).members,
            berk_view
                .members
                .iter()
                .map(|m| GroupMember { me: !m.me, ..m.clone() })
                .collect::<Vec<_>>()
        );
        cem.send_group_text(&server, g_c, "devam").unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert_eq!(texts(&berk, g_b), [(CEM.to_owned(), "devam".to_owned())]);
    }

    #[test]
    fn a_removed_member_can_be_added_again() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        let cem_in_ayla = ayla
            .contacts()
            .unwrap()
            .into_iter()
            .find(|c| c.address == CEM)
            .unwrap()
            .id;
        ayla.remove_from_group(&server, g_a, CEM).unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(cem.groups().unwrap()[0].gone);
        ayla.add_to_group(&server, g_a, cem_in_ayla).unwrap();
        let events = settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(
            events[2].contains(&Event::GroupJoined { group: g_c }),
            "{:?}",
            events[2]
        );
        assert!(!cem.groups().unwrap()[0].gone);
        assert_eq!(members(&cem, g_c), [AYLA, BERK, CEM]);
        berk.send_group_text(&server, g_b, "tekrar hoş geldin").unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert_eq!(texts(&cem, g_c), [(BERK.to_owned(), "tekrar hoş geldin".to_owned())]);
    }

    #[test]
    fn an_admin_deletes_the_group_for_everyone() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        berk.send_group_text(&server, g_b, "silinecek").unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(matches!(berk.delete_group(&server, g_b), Err(DeviceError::NotAdmin)));
        ayla.delete_group(&server, g_a).unwrap();
        let events = settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(
            events[1].contains(&Event::GroupDeleted { group: g_b }),
            "{:?}",
            events[1]
        );
        assert!(events[2].contains(&Event::GroupDeleted { group: g_c }));
        for (device, group) in [(&ayla, g_a), (&berk, g_b), (&cem, g_c)] {
            assert!(device.groups().unwrap().is_empty());
            assert!(device.group_messages(group).unwrap().is_empty());
            let epochs: i64 = device
                .db
                .query_row("SELECT count(*) FROM group_epochs", [], |row| row.get(0))
                .unwrap();
            assert_eq!(epochs, 0, "no keys left");
        }
        assert!(berk.send_group_text(&server, g_b, "kimse yok").is_err());
    }

    #[test]
    fn two_admins_changing_one_epoch_end_on_one_roster() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        let (_d, mut dan) = device(&server, "dan");
        let (dan_in_berk, _) = befriend(&server, &mut berk, &mut dan);
        ayla.set_admin(&server, g_a, BERK, true).unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        let admins = |device: &Device, group| -> Vec<String> {
            let group = device.groups().unwrap().into_iter().find(|g| g.id == group).unwrap();
            let mut admins: Vec<String> = group
                .members
                .into_iter()
                .filter(|m| m.admin)
                .map(|m| m.address)
                .collect();
            admins.sort();
            admins
        };
        assert_eq!(admins(&cem, g_c), [AYLA, BERK]);

        // At once, out of each other's reach: Ayla removes Cem, Berk adds Dan.
        ayla.remove_from_group(&server, g_a, CEM).unwrap();
        berk.add_to_group(&server, g_b, dan_in_berk).unwrap();
        let events = settle(&server, &mut [&mut ayla, &mut berk, &mut cem, &mut dan]);
        let g_d = events[3]
            .iter()
            .find_map(|e| match e {
                Event::GroupJoined { group } => Some(*group),
                _ => None,
            })
            .expect("Dan joined");
        const DAN: &str = "dan@chat.example.org";
        for (device, group) in [(&ayla, g_a), (&berk, g_b), (&dan, g_d)] {
            assert_eq!(members(device, group), [AYLA, BERK, DAN]);
        }
        let epoch = |device: &Device, group: GroupRow| device.newest_epoch(group).unwrap().epoch;
        assert_eq!(epoch(&ayla, g_a), epoch(&berk, g_b));
        assert_eq!(epoch(&ayla, g_a), epoch(&dan, g_d));
        assert!(cem.groups().unwrap()[0].gone);

        dan.send_group_text(&server, g_d, "yeni geldim").unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem, &mut dan]);
        assert!(texts(&ayla, g_a).contains(&(DAN.to_owned(), "yeni geldim".to_owned())));
        assert!(texts(&berk, g_b).contains(&(DAN.to_owned(), "yeni geldim".to_owned())));
        assert!(texts(&cem, g_c).is_empty());
    }

    #[test]
    fn the_server_learns_nothing_of_the_group() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [_, g_b, _], _) = group_of_three(&server);
        berk.send_group_text(&server, g_b, "GRUP-CANARY").unwrap();
        let in_server = |needle: &[u8]| {
            server
                .service
                .borrow()
                .store_dump()
                .iter()
                .any(|value| value.windows(needle.len()).any(|w| w == needle))
        };
        assert!(!in_server(b"GRUP-CANARY"));
        assert!(!in_server(b"Kamp"), "nor its name");
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(!in_server(b"GRUP-CANARY"));
    }
}
