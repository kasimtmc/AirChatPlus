//! Static key renewal (protocol §6.9, §14.3): a new static key every week, published at the server
//! and told to every contact until it takes it; an older one kept while it may still be needed.
//!
//! Unlike AirChat, which keeps an older key 25 hours (envelopes live a day), this keeps it 30 days
//! after the next one: mail and requests sealed to it may wait that long at the server (M-5).

use airchat_protocol::{chat::ChatMessage, crypto::kem::DecapsulationKey, mail::SignedStaticKey};
use rusqlite::params;

use crate::{
    account::Transport,
    device::{Device, DeviceError, now_ms},
};

const DAY_MS: i64 = 86_400_000;
/// A new static key after a week.
const RENEW_MS: i64 = 7 * DAY_MS;
/// An older key lives on this long after the next one is made.
const KEEP_MS: i64 = 30 * DAY_MS;
/// A contact that has not taken the newest key is told again after a day.
const TELL_AGAIN_MS: i64 = DAY_MS;

impl Device {
    /// Renews the static key when due, tells contacts, forgets keys no longer needed, and sends
    /// what that queued. Run whenever the mailbox connection opens.
    pub fn maintain(&mut self, transport: &dyn Transport) -> Result<(), DeviceError> {
        self.maintain_at(transport, now_ms())
    }

    pub(crate) fn maintain_at(&mut self, transport: &dyn Transport, now: i64) -> Result<(), DeviceError> {
        self.own()?;
        let (newest, created_at): (u32, i64) = self.db.query_row(
            "SELECT version, created_at FROM static_keys ORDER BY version DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let newest = if now - created_at >= RENEW_MS {
            self.renew(newest + 1, now)?
        } else {
            newest
        };
        self.tell(newest, now)?;
        self.forget(newest, now)?;
        self.forget_group_keys(now)?;
        // Best effort: what is not sent now waits for the next time.
        let _ = self.publish(transport);
        let _ = self.flush(transport);
        Ok(())
    }

    fn renew(&mut self, version: u32, now: i64) -> Result<u32, DeviceError> {
        let key = DecapsulationKey::generate()?;
        self.db.execute(
            "INSERT INTO static_keys (version, seed, created_at) VALUES (?1, ?2, ?3)",
            params![version, &key.seed().expose()[..], now],
        )?;
        if let Some(own) = self.own.as_mut() {
            own.static_keys.insert(0, (version, key));
        }
        Ok(version)
    }

    /// Tells the contacts that have not taken the newest key, at most once a day each.
    fn tell(&mut self, newest: u32, now: i64) -> Result<(), DeviceError> {
        let own = self.own()?;
        let (_, key) = own.static_keys.first().ok_or(DeviceError::NotSignedIn)?;
        let signed = SignedStaticKey::new(&own.session.identity, newest, key.encapsulation_key());
        let record = ChatMessage::StaticKey {
            version: signed.version,
            key: signed.key,
            signature: signed.signature,
        };
        let behind: Vec<i64> = {
            let mut statement = self
                .db
                .prepare("SELECT id FROM contacts WHERE our_static_taken < ?1 AND static_told_at <= ?2")?;
            statement
                .query_map(params![newest, now - TELL_AGAIN_MS], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        for contact in behind {
            self.queue(contact, &record)?;
            self.db.execute(
                "UPDATE contacts SET static_told_at = ?2 WHERE id = ?1",
                params![contact, now],
            )?;
        }
        Ok(())
    }

    /// Forgets an older key once every contact took a newer one and the next one is 30 days old.
    fn forget(&mut self, newest: u32, now: i64) -> Result<(), DeviceError> {
        let oldest_taken: u32 = self.db.query_row(
            "SELECT coalesce(min(our_static_taken), ?1) FROM contacts",
            [newest],
            |row| row.get(0),
        )?;
        let gone: Vec<u32> = {
            let mut statement = self.db.prepare(
                "SELECT old.version FROM static_keys AS old JOIN static_keys AS next ON next.version = old.version + 1
                 WHERE old.version < ?1 AND next.created_at <= ?2",
            )?;
            statement
                .query_map(params![oldest_taken.min(newest), now - KEEP_MS], |row| row.get(0))?
                .collect::<Result<_, _>>()?
        };
        for version in gone {
            self.db
                .execute("DELETE FROM static_keys WHERE version = ?1", [version])?;
            if let Some(own) = self.own.as_mut() {
                own.static_keys.retain(|(v, _)| *v != version);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use airchat_protocol::account::{Answer, Request};

    use crate::{
        mailbox::tests::{connect, pair},
        testing::Server,
    };

    use super::*;

    fn versions(device: &Device) -> Vec<u32> {
        let mut statement = device
            .db
            .prepare("SELECT version FROM static_keys ORDER BY version")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn published(server: &Server, name: &str) -> u32 {
        match server.ask(Request::Lookup { name: name.into() }) {
            Answer::Keys { static_key, .. } => static_key.version,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn static_keys_are_renewed_told_and_forgotten() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        let now = now_ms();
        ayla.maintain_at(&server, now).unwrap();
        assert_eq!(versions(&ayla), [0], "not a week yet");

        let week = now + RENEW_MS;
        ayla.maintain_at(&server, week).unwrap();
        assert_eq!(versions(&ayla), [0, 1]);
        assert_eq!(published(&server, "ayla"), 1, "lookups give the new key");
        // Berk takes it and seals to it from then on.
        connect(&server, &mut berk);
        let berk_holds: u32 = berk
            .db
            .query_row("SELECT static_version FROM contacts WHERE id = ?1", [to_ayla], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(berk_holds, 1);
        connect(&server, &mut ayla);
        let taken: u32 = ayla
            .db
            .query_row(
                "SELECT our_static_taken FROM contacts WHERE id = ?1",
                [to_berk],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(taken, 1);
        berk.send_text(&server, to_ayla, "after the renewal").unwrap();
        assert_eq!(connect(&server, &mut ayla).len(), 1, "the text opens");

        // Kept 30 days after the next one, then forgotten; version 1 stays, the newest berk took.
        ayla.maintain_at(&server, week + KEEP_MS - 1).unwrap();
        assert_eq!(versions(&ayla), [0, 1, 2], "renewed again meanwhile");
        ayla.maintain_at(&server, week + KEEP_MS).unwrap();
        assert_eq!(versions(&ayla), [1, 2]);
    }

    #[test]
    fn a_key_stays_while_a_contact_has_not_taken_a_newer_one() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), _, to_ayla) = pair(&server);
        let week = now_ms() + RENEW_MS;
        ayla.maintain_at(&server, week).unwrap();
        // Berk is away: mail sealed to version 0 can still come, so it stays.
        ayla.maintain_at(&server, week + 2 * KEEP_MS).unwrap();
        assert_eq!(versions(&ayla)[0], 0);
        let queued = |device: &Device| -> u32 {
            device
                .db
                .query_row("SELECT count(*) FROM outbox", [], |row| row.get(0))
                .unwrap()
        };
        ayla.flush(&server).unwrap();
        connect(&server, &mut berk);
        let berk_holds: u32 = berk
            .db
            .query_row("SELECT static_version FROM contacts WHERE id = ?1", [to_ayla], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(berk_holds, *versions(&ayla).last().unwrap(), "the newest");
        assert_eq!(queued(&ayla), 0);
    }
}
