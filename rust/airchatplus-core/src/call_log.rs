//! The call log: calls placed, taken and missed, with a contact or a group, kept in the encrypted
//! database like the messages.

use airchat_protocol::chat::{EndReason, StreamId};
use rusqlite::params;

use crate::{
    device::{Device, DeviceError, now_ms},
    groups::GroupRow,
    mailbox::ContactId,
};

/// Calls kept in the log, newest first.
const MAX_LOGGED: i64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    Outgoing,
    /// Taken, or turned down here.
    Incoming,
    /// Rang here (or could not) and nobody took it.
    Missed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRecord {
    pub id: i64,
    /// The contact called or calling; none in a group call.
    pub contact: Option<ContactId>,
    pub group: Option<GroupRow>,
    pub kind: CallKind,
    pub video: bool,
    pub started_at: i64,
    /// Milliseconds from the answer to the end; 0 if nobody answered.
    pub duration_ms: i64,
}

impl Device {
    /// A call starts here or rings here.
    pub(crate) fn log_call(
        &self,
        stream: &StreamId,
        contact: Option<ContactId>,
        group: Option<GroupRow>,
        outgoing: bool,
        video: bool,
    ) {
        let _ = self.db.execute(
            "INSERT OR IGNORE INTO call_log (stream, contact, group_row, outgoing, video, started_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![stream.as_slice(), contact, group, outgoing, video, now_ms()],
        );
        let _ = self.db.execute(
            "DELETE FROM call_log WHERE id NOT IN (SELECT id FROM call_log ORDER BY started_at DESC LIMIT ?1)",
            [MAX_LOGGED],
        );
    }

    /// A contact's call never got as far as ringing here.
    pub(crate) fn log_missed_call(&self, stream: &StreamId, contact: ContactId) {
        self.log_call(stream, Some(contact), None, false, false);
        self.log_call_ended(stream, EndReason::NoAnswer);
    }

    pub(crate) fn log_call_answered(&self, stream: &StreamId) {
        let _ = self.db.execute(
            "UPDATE call_log SET answered_at = ?2 WHERE stream = ?1 AND answered_at IS NULL",
            params![stream.as_slice(), now_ms()],
        );
    }

    pub(crate) fn log_call_ended(&self, stream: &StreamId, reason: EndReason) {
        let _ = self.db.execute(
            "UPDATE call_log SET ended_at = ?2, declined = ?3 WHERE stream = ?1 AND ended_at IS NULL",
            params![stream.as_slice(), now_ms(), reason == EndReason::Declined],
        );
    }

    /// The call log, newest first.
    pub fn call_log(&self) -> Result<Vec<CallRecord>, DeviceError> {
        let mut statement = self.db.prepare(
            "SELECT id, contact, group_row, outgoing, video, started_at, answered_at, ended_at, declined
             FROM call_log ORDER BY started_at DESC",
        )?;
        let rows = statement.query_map([], |row| {
            let outgoing: bool = row.get(3)?;
            let answered_at: Option<i64> = row.get(6)?;
            let ended_at: Option<i64> = row.get(7)?;
            let declined: bool = row.get(8)?;
            let kind = match (outgoing, answered_at.is_some() || declined) {
                (true, _) => CallKind::Outgoing,
                (false, true) => CallKind::Incoming,
                (false, false) => CallKind::Missed,
            };
            Ok(CallRecord {
                id: row.get(0)?,
                contact: row.get(1)?,
                group: row.get(2)?,
                kind,
                video: row.get(4)?,
                started_at: row.get(5)?,
                duration_ms: match (answered_at, ended_at) {
                    (Some(answered), Some(ended)) => (ended - answered).max(0),
                    _ => 0,
                },
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}
