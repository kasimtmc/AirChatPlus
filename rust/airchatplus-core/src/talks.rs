//! Push-to-talk with a contact (protocol §17.3), over a relay room of its own like a call between
//! two. The contact's device plays it only while the platform says it listens to that contact
//! ([`Device::set_talk_listener`]); a talk not heard live becomes a voice message, which the platform
//! records and sends as a file.
//!
//! The push-to-talk settings live here, encrypted with the rest; the platform reads them to decide
//! whether its user listens now.

use airchat_protocol::{
    chat::{ChatMessage, StreamId},
    crypto::random,
    relay::{Invite, Purpose},
};
use rusqlite::{OptionalExtension, params};

use crate::{
    account::Transport,
    calls::{CallRoom, CallStep, Link, media_error},
    device::{Device, DeviceError, now_ms},
    mailbox::{ContactId, Event, MessageRow},
};

/// Audio records a talk holds while its link is not up: 5 s of it (§17.3).
pub(crate) const MAX_PENDING: usize = 250;
/// The type of a talk's voice message (§17.3): the hearer's copy goes a while after it was played.
pub const TALK_VOICE_MIME: &str = "audio/ogg;talk=1";
/// How long the hearer keeps a talk's voice message once it was first played.
const PLAYED_KEEP_MS: i64 = 15 * 60 * 1000;

/// When this device's user takes push-to-talk (§17.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TalkSettings {
    /// Off until then (milliseconds since the epoch); 0 if not turned off, `i64::MAX` for good.
    pub off_until: i64,
    /// On only between these minutes of the local day, from the first to the second (which may be
    /// the next day's); `None` at any hour.
    pub hours: Option<(u16, u16)>,
}

impl Device {
    /// Talks to a contact: the invite is mailed and the room listed in [`Device::relays`]. Then
    /// [`Device::call_audio`] with the talk's id for each packet, and [`Device::end_talk`].
    pub fn start_talk(&mut self, transport: &dyn Transport, contact: ContactId) -> Result<StreamId, DeviceError> {
        self.own()?;
        if self.contact_blocked(contact)? {
            return Err(DeviceError::Blocked);
        }
        if self.group_call.is_some() {
            return Err(DeviceError::Busy);
        }
        let id = random::array::<16>()?;
        let effects = self.media.start_talk(contact, id).map_err(media_error)?;
        let invite = Invite::new(2, Purpose::Talk, id)?;
        self.queue(contact, &ChatMessage::RelayInvite(invite.clone()))?;
        self.calls.insert(
            invite.room,
            CallRoom {
                contact,
                id,
                token: invite.token.clone(),
                opener: true,
                created_at: now_ms(),
                link: Link::Idle,
                pending: Vec::new(),
                lost_at: None,
                talk: true,
            },
        );
        // *talk start* waits for the link.
        let step = self.apply(effects);
        self.call_events.extend(step.events);
        let _ = self.flush(transport);
        Ok(id)
    }

    /// The button was let go: *talk end*, and the room goes.
    pub fn end_talk(&mut self, id: StreamId) -> CallStep {
        let effects = self.media.end_talk(id);
        self.apply(effects)
    }

    /// An invite to a talk, from a contact's mail: its room is joined at once, unless a call is on
    /// (§17.3); whether it plays is decided when *talk start* comes.
    pub(crate) fn take_talk_invite(&mut self, contact: ContactId, invite: &Invite) -> Vec<Event> {
        if invite.size != 2
            || self.calls.values().any(|c| !c.talk || c.id == invite.reference)
            || self.group_call.is_some()
        {
            return Vec::new();
        }
        self.calls.insert(
            invite.room,
            CallRoom {
                contact,
                id: invite.reference,
                token: invite.token.clone(),
                opener: false,
                created_at: now_ms(),
                link: Link::Idle,
                pending: Vec::new(),
                lost_at: None,
                talk: true,
            },
        );
        vec![Event::RelayWanted]
    }

    /// The user played a voice message: if it is a talk's that came, its content goes 15 minutes
    /// from the first time (§17.3).
    pub fn voice_played(&self, message: MessageRow) -> Result<(), DeviceError> {
        self.db.execute(
            "UPDATE messages SET played_at = ?2
             WHERE id = ?1 AND outgoing = 0 AND mime = ?3 AND played_at IS NULL",
            params![message, now_ms(), TALK_VOICE_MIME],
        )?;
        Ok(())
    }

    /// Deletes the content of talks' voice messages played 15 minutes ago or more, keeping the
    /// messages as expired; true if any went.
    pub fn expire_voice(&self) -> Result<bool, DeviceError> {
        self.expire_voice_at(now_ms())
    }

    pub(crate) fn expire_voice_at(&self, now: i64) -> Result<bool, DeviceError> {
        let due: Vec<MessageRow> = {
            let mut statement = self.db.prepare(
                "SELECT id FROM messages
                 WHERE outgoing = 0 AND mime = ?1 AND expired = 0 AND played_at <= ?2",
            )?;
            statement
                .query_map(params![TALK_VOICE_MIME, now - PLAYED_KEEP_MS], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        for message in &due {
            self.files.delete(*message)?;
            self.db
                .execute("UPDATE messages SET expired = 1, stored = 0 WHERE id = ?1", [message])?;
        }
        Ok(!due.is_empty())
    }

    /// The contact whose talks play now, if any: the one whose conversation is on screen while its
    /// user takes push-to-talk (§17.3).
    pub fn set_talk_listener(&mut self, contact: Option<ContactId>) {
        self.talk_listener = contact;
    }

    pub fn talk_settings(&self) -> Result<TalkSettings, DeviceError> {
        let value = |key: &str| -> Result<Option<i64>, DeviceError> {
            Ok(self
                .db
                .query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| row.get(0))
                .optional()?)
        };
        let minute = |v: i64| u16::try_from(v).ok().filter(|m| *m < 24 * 60);
        let hours = match (value("talk_from")?.and_then(minute), value("talk_to")?.and_then(minute)) {
            (Some(from), Some(to)) => Some((from, to)),
            _ => None,
        };
        Ok(TalkSettings {
            off_until: value("talk_off_until")?.unwrap_or(0),
            hours,
        })
    }

    pub fn set_talk_settings(&self, settings: TalkSettings) -> Result<(), DeviceError> {
        let set = |key: &str, value: Option<i64>| -> Result<(), DeviceError> {
            match value {
                Some(value) => self.db.execute(
                    "INSERT INTO settings (key, value) VALUES (?1, ?2)
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    params![key, value],
                )?,
                None => self.db.execute("DELETE FROM settings WHERE key = ?1", [key])?,
            };
            Ok(())
        };
        set("talk_off_until", Some(settings.off_until))?;
        set("talk_from", settings.hours.map(|(from, _)| i64::from(from)))?;
        set("talk_to", settings.hours.map(|(_, to)| i64::from(to)))
    }
}
