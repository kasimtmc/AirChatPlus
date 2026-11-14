//! The AirChat+ client core. It does no I/O of its own: the platform carries requests to the server
//! ([`account::Transport`]) and keeps what the core hands it encrypted.

pub mod account;
