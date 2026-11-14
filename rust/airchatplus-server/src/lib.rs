//! The AirChat+ server (docs/architecture.md): accounts at stage 1; mailboxes, the relay and the
//! transparency log come with later stages. It holds ciphertext and as little else as delivery
//! needs, and keeps no logs of people (requirements S-4, S-5).

#![forbid(unsafe_code)]

pub mod limits;
pub mod service;
pub mod store;
