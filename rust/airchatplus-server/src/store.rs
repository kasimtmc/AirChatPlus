//! What the server keeps (docs/architecture.md §3), in SQLite: accounts and sessions, and the names
//! of deleted accounts while they wait to be free again. Nothing about addresses, times beyond the
//! day, or anyone's contacts.

use std::path::Path;

use airchat_protocol::{
    account::{Params, SALT_LEN},
    identity::PublicIdentity,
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
    pub fn replace_identity(&self, name: &str, identity: &PublicIdentity) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE accounts SET identity = ?2 WHERE name = ?1",
            params![name, &identity.as_bytes()[..]],
        )?;
        self.db.execute("DELETE FROM sessions WHERE name = ?1", [name])?;
        Ok(())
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
    #[cfg(test)]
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
    #[cfg(test)]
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
