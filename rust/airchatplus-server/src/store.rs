//! What the server keeps (docs/architecture.md §3), in SQLite: accounts and sessions, the names of
//! deleted accounts while they wait to be free again, each account's newest static key and the hashes
//! of its delivery keys, the mail and requests waiting for it, and the sealed files it sent that are
//! not taken yet. Nothing about addresses, senders, recipients, times beyond the day, or anyone's
//! contacts.

use std::path::Path;

use airchat_protocol::{
    account::{Params, SALT_LEN},
    identity::PublicIdentity,
    mail::SignedStaticKey,
};
use rusqlite::{Connection, OptionalExtension, params};

pub const VERIFIER_LEN: usize = 32;

/// The server's record of an account.
pub struct Account {
    pub name: String,
    pub identity: PublicIdentity,
    pub salt: [u8; SALT_LEN],
    pub params: Params,
    /// `Argon2id(auth_key, verifier_salt)` (§13.2).
    pub verifier: [u8; VERIFIER_LEN],
    pub verifier_salt: [u8; SALT_LEN],
}

/// A session, found by the hash of its token.
pub struct Session {
    pub name: String,
    pub identity: PublicIdentity,
}

/// What waits in a mailbox (§14.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Waiting {
    Mail { id: i64, mail: Vec<u8> },
    Request { id: i64, request: Vec<u8> },
}

pub struct Store {
    db: Connection,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(db: Connection) -> rusqlite::Result<Self> {
        // secure_delete: what is deleted is overwritten, not left in free pages of the file.
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS accounts (
                 name TEXT PRIMARY KEY,
                 identity BLOB NOT NULL,
                 salt BLOB NOT NULL,
                 memory_kib INTEGER NOT NULL,
                 iterations INTEGER NOT NULL,
                 parallelism INTEGER NOT NULL,
                 verifier BLOB NOT NULL,
                 verifier_salt BLOB NOT NULL,
                 created_day INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS sessions (
                 token_hash BLOB PRIMARY KEY,
                 name TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
                 identity BLOB NOT NULL,
                 last_day INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS quarantine (
                 name TEXT PRIMARY KEY,
                 until_day INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS static_keys (
                 name TEXT PRIMARY KEY REFERENCES accounts(name) ON DELETE CASCADE,
                 version INTEGER NOT NULL,
                 key BLOB NOT NULL,
                 signature BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS delivery_keys (
                 name TEXT PRIMARY KEY REFERENCES accounts(name) ON DELETE CASCADE,
                 hash BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS group_delivery_keys (
                 name TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
                 hash BLOB NOT NULL,
                 PRIMARY KEY (name, hash)
             );
             CREATE TABLE IF NOT EXISTS mailbox (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
                 request INTEGER NOT NULL,
                 body BLOB NOT NULL,
                 arrived_day INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS mailbox_by_name ON mailbox (name, id);
             CREATE TABLE IF NOT EXISTS files (
                 id BLOB PRIMARY KEY,
                 owner TEXT NOT NULL REFERENCES accounts(name) ON DELETE CASCADE,
                 length INTEGER NOT NULL,
                 upload_hash BLOB NOT NULL,
                 stored_day INTEGER NOT NULL,
                 content BLOB
             );
             CREATE TABLE IF NOT EXISTS file_tokens (
                 file BLOB NOT NULL REFERENCES files(id) ON DELETE CASCADE,
                 hash BLOB NOT NULL,
                 PRIMARY KEY (file, hash)
             );",
        )?;
        Ok(Self { db })
    }

    /// The server's own secret (fake salts, §13.3), made on first use.
    pub fn secret(&self, make: impl FnOnce() -> [u8; 32]) -> rusqlite::Result<[u8; 32]> {
        let stored: Option<Vec<u8>> = self
            .db
            .query_row("SELECT value FROM meta WHERE key = 'secret'", [], |row| row.get(0))
            .optional()?;
        if let Some(secret) = stored.and_then(|s| <[u8; 32]>::try_from(s).ok()) {
            return Ok(secret);
        }
        let secret = make();
        self.db.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('secret', ?1)",
            [&secret[..]],
        )?;
        Ok(secret)
    }

    pub fn account(&self, name: &str) -> rusqlite::Result<Option<Account>> {
        self.db
            .query_row(
                "SELECT name, identity, salt, memory_kib, iterations, parallelism, verifier, verifier_salt
                 FROM accounts WHERE name = ?1",
                [name],
                |row| {
                    Ok(Account {
                        name: row.get(0)?,
                        identity: PublicIdentity::from_bytes(blob(row, 1)?),
                        salt: blob(row, 2)?,
                        params: Params {
                            memory_kib: row.get(3)?,
                            iterations: row.get(4)?,
                            parallelism: row.get(5)?,
                        },
                        verifier: blob(row, 6)?,
                        verifier_salt: blob(row, 7)?,
                    })
                },
            )
            .optional()
    }

    /// Whether the name is an account's, or a deleted account's still in quarantine on `today`.
    pub fn name_taken(&self, name: &str, today: i64) -> rusqlite::Result<bool> {
        self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM accounts WHERE name = ?1)
                 OR EXISTS (SELECT 1 FROM quarantine WHERE name = ?1 AND until_day > ?2)",
            params![name, today],
            |row| row.get(0),
        )
    }

    pub fn insert_account(&self, account: &Account, today: i64) -> rusqlite::Result<()> {
        self.db
            .execute("DELETE FROM quarantine WHERE name = ?1", [&account.name])?;
        self.db.execute(
            "INSERT INTO accounts
                 (name, identity, salt, memory_kib, iterations, parallelism, verifier, verifier_salt, created_day)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                account.name,
                &account.identity.as_bytes()[..],
                &account.salt[..],
                account.params.memory_kib,
                account.params.iterations,
                account.params.parallelism,
                &account.verifier[..],
                &account.verifier_salt[..],
                today,
            ],
        )?;
        Ok(())
    }

    /// Replaces the password material of an account.
    pub fn set_password(
        &self,
        name: &str,
        salt: &[u8; SALT_LEN],
        params: Params,
        verifier: &[u8; VERIFIER_LEN],
        verifier_salt: &[u8; SALT_LEN],
    ) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE accounts SET salt = ?2, memory_kib = ?3, iterations = ?4, parallelism = ?5,
                 verifier = ?6, verifier_salt = ?7
             WHERE name = ?1",
            params![
                name,
                &salt[..],
                params.memory_kib,
                params.iterations,
                params.parallelism,
                &verifier[..],
                &verifier_salt[..],
            ],
        )?;
        Ok(())
    }

    /// Makes `identity` the account's key (a new device, A-5) and ends every session of the old one.
    /// A new device (A-5): its key, and nothing of the old device's: no sessions, no static key or
    /// delivery key, and no mail or requests, which were sealed to the old device's keys.
    pub fn replace_identity(&self, name: &str, identity: &PublicIdentity) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE accounts SET identity = ?2 WHERE name = ?1",
            params![name, &identity.as_bytes()[..]],
        )?;
        for table in [
            "sessions",
            "static_keys",
            "delivery_keys",
            "group_delivery_keys",
            "mailbox",
        ] {
            self.db
                .execute(&format!("DELETE FROM {table} WHERE name = ?1"), [name])?;
        }
        Ok(())
    }

    pub fn static_key(&self, name: &str) -> rusqlite::Result<Option<SignedStaticKey>> {
        let row: Option<(u32, Vec<u8>, Vec<u8>)> = self
            .db
            .query_row(
                "SELECT version, key, signature FROM static_keys WHERE name = ?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        Ok(row.and_then(|(version, key, signature)| {
            Some(SignedStaticKey {
                version,
                key: airchat_protocol::crypto::kem::EncapsulationKey::from_bytes(&key).ok()?,
                signature: signature.try_into().ok()?,
            })
        }))
    }

    pub fn set_static_key(&self, name: &str, key: &SignedStaticKey) -> rusqlite::Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO static_keys (name, version, key, signature) VALUES (?1, ?2, ?3, ?4)",
            params![name, key.version, &key.key.as_bytes()[..], &key.signature[..]],
        )?;
        Ok(())
    }

    pub fn delivery_key_hash(&self, name: &str) -> rusqlite::Result<Option<[u8; 32]>> {
        self.db
            .query_row("SELECT hash FROM delivery_keys WHERE name = ?1", [name], |row| {
                blob(row, 0)
            })
            .optional()
    }

    pub fn set_delivery_key_hash(&self, name: &str, hash: &[u8; 32]) -> rusqlite::Result<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO delivery_keys (name, hash) VALUES (?1, ?2)",
            params![name, &hash[..]],
        )?;
        Ok(())
    }

    /// Whether `hash` is one of the account's group delivery keys (§16.2).
    pub fn has_group_delivery_key(&self, name: &str, hash: &[u8; 32]) -> rusqlite::Result<bool> {
        self.db
            .query_row(
                "SELECT 1 FROM group_delivery_keys WHERE name = ?1 AND hash = ?2",
                params![name, &hash[..]],
                |_| Ok(()),
            )
            .optional()
            .map(|found| found.is_some())
    }

    pub fn group_delivery_key_count(&self, name: &str) -> rusqlite::Result<u64> {
        let count: i64 = self.db.query_row(
            "SELECT count(*) FROM group_delivery_keys WHERE name = ?1",
            [name],
            |row| row.get(0),
        )?;
        Ok(count.unsigned_abs())
    }

    pub fn add_group_delivery_key(&self, name: &str, hash: &[u8; 32]) -> rusqlite::Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO group_delivery_keys (name, hash) VALUES (?1, ?2)",
            params![name, &hash[..]],
        )?;
        Ok(())
    }

    pub fn remove_group_delivery_key(&self, name: &str, hash: &[u8; 32]) -> rusqlite::Result<()> {
        self.db.execute(
            "DELETE FROM group_delivery_keys WHERE name = ?1 AND hash = ?2",
            params![name, &hash[..]],
        )?;
        Ok(())
    }

    /// Leaves mail (`request` false) or a request for `name`; returns its id.
    pub fn deposit(&self, name: &str, request: bool, body: &[u8], today: i64) -> rusqlite::Result<i64> {
        self.db.execute(
            "INSERT INTO mailbox (name, request, body, arrived_day) VALUES (?1, ?2, ?3, ?4)",
            params![name, request, body, today],
        )?;
        Ok(self.db.last_insert_rowid())
    }

    /// How much mail (`request` false) or how many requests wait for `name`.
    pub fn waiting_count(&self, name: &str, request: bool) -> rusqlite::Result<u64> {
        let count: i64 = self.db.query_row(
            "SELECT count(*) FROM mailbox WHERE name = ?1 AND request = ?2",
            params![name, request],
            |row| row.get(0),
        )?;
        Ok(count.unsigned_abs())
    }

    /// What waits for `name` with an id above `after`, oldest first, at most `limit` of it.
    pub fn waiting(&self, name: &str, after: i64, limit: u32) -> rusqlite::Result<Vec<Waiting>> {
        let mut statement = self
            .db
            .prepare("SELECT id, request, body FROM mailbox WHERE name = ?1 AND id > ?2 ORDER BY id LIMIT ?3")?;
        statement
            .query_map(params![name, after, limit], |row| {
                let (id, request, body): (i64, bool, Vec<u8>) = (row.get(0)?, row.get(1)?, row.get(2)?);
                Ok(if request {
                    Waiting::Request { id, request: body }
                } else {
                    Waiting::Mail { id, mail: body }
                })
            })?
            .collect()
    }

    /// Deletes what `name`'s device took; another account's id deletes nothing.
    pub fn taken(&self, name: &str, id: i64) -> rusqlite::Result<()> {
        self.db
            .execute("DELETE FROM mailbox WHERE name = ?1 AND id = ?2", params![name, id])?;
        Ok(())
    }

    /// Deletes what waited since before `before_day` (M-5), and frees names whose quarantine ended.
    pub fn expire(&self, before_day: i64, today: i64) -> rusqlite::Result<()> {
        self.db
            .execute("DELETE FROM mailbox WHERE arrived_day < ?1", [before_day])?;
        self.db
            .execute("DELETE FROM files WHERE stored_day < ?1", [before_day])?;
        self.db
            .execute("DELETE FROM quarantine WHERE until_day < ?1", [today])?;
        Ok(())
    }

    /// Bytes of the account's files not taken yet (§18.2).
    pub fn files_waiting(&self, owner: &str) -> rusqlite::Result<u64> {
        let total: i64 = self.db.query_row(
            "SELECT coalesce(sum(length), 0) FROM files WHERE owner = ?1",
            [owner],
            |row| row.get(0),
        )?;
        Ok(total.unsigned_abs())
    }

    /// Room for a file: its content comes with the upload.
    pub fn insert_file(
        &self,
        id: &[u8; 16],
        owner: &str,
        length: u32,
        upload_hash: &[u8; 32],
        token_hashes: &[[u8; 32]],
        today: i64,
    ) -> rusqlite::Result<()> {
        self.db.execute(
            "INSERT INTO files (id, owner, length, upload_hash, stored_day) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![&id[..], owner, length, &upload_hash[..], today],
        )?;
        for hash in token_hashes {
            self.db.execute(
                "INSERT OR IGNORE INTO file_tokens (file, hash) VALUES (?1, ?2)",
                params![&id[..], &hash[..]],
            )?;
        }
        Ok(())
    }

    /// A file's length, the hash of its upload token, and whether its content is here.
    pub fn file(&self, id: &[u8; 16]) -> rusqlite::Result<Option<(u64, [u8; 32], bool)>> {
        self.db
            .query_row(
                "SELECT length, upload_hash, content IS NOT NULL FROM files WHERE id = ?1",
                [&id[..]],
                |row| Ok((row.get::<_, i64>(0)?.unsigned_abs(), blob(row, 1)?, row.get(2)?)),
            )
            .optional()
    }

    pub fn put_file_content(&self, id: &[u8; 16], content: &[u8]) -> rusqlite::Result<()> {
        self.db
            .execute("UPDATE files SET content = ?2 WHERE id = ?1", params![&id[..], content])?;
        Ok(())
    }

    /// A file's content, if it is here and `token_hash` is one of its tokens not spent.
    pub fn file_content(&self, id: &[u8; 16], token_hash: &[u8; 32]) -> rusqlite::Result<Option<Vec<u8>>> {
        self.db
            .query_row(
                "SELECT f.content FROM files f JOIN file_tokens t ON t.file = f.id
                 WHERE f.id = ?1 AND t.hash = ?2 AND f.content IS NOT NULL",
                params![&id[..], &token_hash[..]],
                |row| row.get(0),
            )
            .optional()
    }

    /// Spends a token; the file goes with its last one. False if the token was not the file's.
    pub fn take_file(&self, id: &[u8; 16], token_hash: &[u8; 32]) -> rusqlite::Result<bool> {
        let spent = self.db.execute(
            "DELETE FROM file_tokens WHERE file = ?1 AND hash = ?2",
            params![&id[..], &token_hash[..]],
        )?;
        self.db.execute(
            "DELETE FROM files WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM file_tokens WHERE file = ?1)",
            [&id[..]],
        )?;
        Ok(spent > 0)
    }

    /// Deletes the account and its sessions at once, and holds its name until `until_day`.
    pub fn delete_account(&self, name: &str, until_day: i64) -> rusqlite::Result<()> {
        self.db.execute("DELETE FROM accounts WHERE name = ?1", [name])?;
        self.db.execute(
            "INSERT OR REPLACE INTO quarantine (name, until_day) VALUES (?1, ?2)",
            params![name, until_day],
        )?;
        Ok(())
    }

    pub fn insert_session(
        &self,
        token_hash: &[u8; 32],
        name: &str,
        identity: &PublicIdentity,
        today: i64,
    ) -> rusqlite::Result<()> {
        self.db.execute(
            "INSERT INTO sessions (token_hash, name, identity, last_day) VALUES (?1, ?2, ?3, ?4)",
            params![&token_hash[..], name, &identity.as_bytes()[..], today],
        )?;
        Ok(())
    }

    pub fn session(&self, token_hash: &[u8; 32]) -> rusqlite::Result<Option<Session>> {
        self.db
            .query_row(
                "SELECT name, identity FROM sessions WHERE token_hash = ?1",
                [&token_hash[..]],
                |row| {
                    Ok(Session {
                        name: row.get(0)?,
                        identity: PublicIdentity::from_bytes(blob(row, 1)?),
                    })
                },
            )
            .optional()
    }

    pub fn touch_session(&self, token_hash: &[u8; 32], today: i64) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE sessions SET last_day = ?2 WHERE token_hash = ?1",
            params![&token_hash[..], today],
        )?;
        Ok(())
    }

    pub fn delete_session(&self, token_hash: &[u8; 32]) -> rusqlite::Result<()> {
        self.db
            .execute("DELETE FROM sessions WHERE token_hash = ?1", [&token_hash[..]])?;
        Ok(())
    }

    /// Ends every session of the account but `keep`.
    pub fn delete_other_sessions(&self, name: &str, keep: &[u8; 32]) -> rusqlite::Result<()> {
        self.db.execute(
            "DELETE FROM sessions WHERE name = ?1 AND token_hash != ?2",
            params![name, &keep[..]],
        )?;
        Ok(())
    }

    /// Every table and column, for tests that check nothing else is kept.
    #[cfg(any(test, feature = "test-util"))]
    pub fn schema(&self) -> Vec<(String, Vec<String>)> {
        let mut tables = self
            .db
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap();
        let names: Vec<String> = tables
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        names
            .into_iter()
            .map(|table| {
                let mut columns = self.db.prepare(&format!("PRAGMA table_info({table})")).unwrap();
                let columns = columns
                    .query_map([], |row| row.get(1))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                (table, columns)
            })
            .collect()
    }

    /// Every value of every row, for tests that look for what must never be kept.
    #[cfg(any(test, feature = "test-util"))]
    pub fn dump(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (table, columns) in self.schema() {
            let mut rows = self.db.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let mut rows = rows.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                for i in 0..columns.len() {
                    out.push(match row.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Blob(b) => b.to_vec(),
                        rusqlite::types::ValueRef::Text(t) => t.to_vec(),
                        other => format!("{other:?}").into_bytes(),
                    });
                }
            }
        }
        out
    }
}

fn blob<const N: usize>(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<[u8; N]> {
    let bytes: Vec<u8> = row.get(index)?;
    <[u8; N]>::try_from(bytes)
        .map_err(|_| rusqlite::Error::InvalidColumnType(index, "blob".into(), rusqlite::types::Type::Blob))
}
