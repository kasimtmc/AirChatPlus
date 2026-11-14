//! Files in groups (protocol §16.4): the file message goes to every member in group mail; the
//! content waits at the server, uploaded once with a download token for each member (§18), and each
//! member is told where it waits in a group message of its own.

use airchat_protocol::{chat::FileMeta, crypto::random, drop::Drop, group::Content};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

use crate::{
    account::Transport,
    device::{Device, DeviceError, now_ms},
    files::{Owner, meta_of},
    groups::{GroupMessageRow, GroupRow, sql},
    mailbox::Event,
};

impl Device {
    /// Sends a file to a group (at most 64 MiB): the file message to every member now, its content
    /// uploaded once.
    pub fn send_group_file(
        &mut self,
        transport: &dyn Transport,
        group: GroupRow,
        bytes: &[u8],
        mime: &str,
        name: &str,
    ) -> Result<GroupMessageRow, DeviceError> {
        let newest = self.newest_epoch(group)?;
        let own = self.own()?;
        let me = own.session.identity.public();
        let address = format!("{}@{}", own.session.name, own.session.server);
        let message_id = random::array::<16>()?;
        let meta = meta_of(bytes, mime, name)?;
        let now = now_ms();
        self.db.execute(
            "INSERT INTO group_messages
                 (group_row, message_id, sender, outgoing, kind, text, sent_at, stored_at, epoch, file_size, file_sha256,
                  mime, file_name)
             VALUES (?1, ?2, ?3, 1, 2, '', ?4, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                group,
                &message_id[..],
                address,
                now,
                sql(newest.epoch),
                meta.size as i64,
                &meta.sha256[..],
                meta.mime,
                meta.name
            ],
        )?;
        let row = self.db.last_insert_rowid();
        self.keep_content(Owner::Group(row), bytes)?;
        self.send_content_as(group, &newest, &Content::File(meta), None, Some(message_id))?;
        let members: Vec<[u8; 32]> = newest
            .roster
            .members()
            .iter()
            .map(|m| m.identity)
            .filter(|m| *m != me)
            .map(|m| *m.as_bytes())
            .collect();
        self.plan_upload(Owner::Group(row), None, &members)?;
        let _ = self.flush(transport);
        Ok(row)
    }

    /// A group file's content, once here whole (ours, always).
    pub fn read_group_file(&self, message: GroupMessageRow) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        self.read_content(Owner::Group(message))
    }

    /// A file message of a member (§16.4): kept, its content to come with the drop.
    pub(crate) fn take_group_file(
        &mut self,
        group: GroupRow,
        epoch: u64,
        sender: &str,
        message_id: &[u8; 16],
        sent_at: i64,
        meta: &FileMeta,
    ) -> Result<Option<GroupMessageRow>, DeviceError> {
        let inserted = self.db.execute(
            "INSERT OR IGNORE INTO group_messages
                 (group_row, message_id, sender, outgoing, kind, text, sent_at, stored_at, epoch, file_size, file_sha256,
                  mime, file_name)
             VALUES (?1, ?2, ?3, 0, 2, '', ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                group,
                &message_id[..],
                sender,
                sent_at,
                now_ms(),
                sql(epoch),
                meta.size as i64,
                &meta.sha256[..],
                meta.mime,
                meta.name
            ],
        )?;
        Ok((inserted > 0).then(|| self.db.last_insert_rowid()))
    }

    /// Where a group file waits for us (§16.4), from the member who sent it: kept to be downloaded.
    pub(crate) fn take_group_drop(
        &mut self,
        group: GroupRow,
        sender: &str,
        drop: &Drop,
    ) -> Result<Vec<Event>, DeviceError> {
        let row: Option<GroupMessageRow> = self
            .db
            .query_row(
                "SELECT id FROM group_messages WHERE group_row = ?1 AND message_id = ?2 AND outgoing = 0 AND sender = ?3
                 AND file_size IS NOT NULL AND stored < file_size",
                params![group, &drop.reference[..], sender],
                |row| row.get(0),
            )
            .optional()?;
        match row {
            Some(row) => self.keep_download(Owner::Group(row), drop),
            None => Ok(Vec::new()),
        }
    }
}
