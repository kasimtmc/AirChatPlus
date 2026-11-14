//! The AirChat+ client core. It does no I/O of its own but its encrypted storage: the platform
//! carries requests to the server ([`account::Transport`]) and frames over its mailbox connection.

pub mod account;
pub mod device;
mod keys;
pub mod mailbox;
#[cfg(test)]
mod testing;
pub mod transfer;
