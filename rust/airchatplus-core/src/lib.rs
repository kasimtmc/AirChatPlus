//! The AirChat+ client core. It does no I/O of its own but its encrypted storage: the platform
//! carries requests to the server ([`account::Transport`]) and frames over its mailbox connection.

pub mod account;
pub mod call_log;
pub mod calls;
pub mod device;
pub mod files;
pub mod group_calls;
pub mod group_files;
pub mod groups;
mod keys;
pub mod mailbox;
pub mod talks;
#[cfg(test)]
mod testing;
pub mod transfer;
