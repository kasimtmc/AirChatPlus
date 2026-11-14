//! Relay rooms (protocol §15): the rooms a device should be in, and the contact link (§6) run over
//! one. Calls use them (§17); files no longer do (they wait at the server, §18).
//!
//! The platform carries the bytes: it opens a WebSocket for each of [`Device::relays`], sends the
//! join, and hands the core what the relay sends ([`Device::relay_ready`], [`Device::relay_frame`]).

use airchat_protocol::{
    crypto::{
        SecretBytes,
        kem::{DecapsulationKey, EncapsulationKey},
        random,
    },
    identity::PublicIdentity,
    link::{Initiator, LocalKeys, RemoteKeys, Responder, Session, TagKey, epoch_at},
    relay::RoomId,
};
use rusqlite::OptionalExtension;
use zeroize::Zeroizing;

use crate::{
    device::{Device, DeviceError, now_ms},
    mailbox::{ContactId, Event},
};

/// Largest file sent: it is read whole into memory to be sealed (§18.1).
pub const MAX_FILE_BYTES: usize = 64 << 20;

/// A room to open or join: the platform connects to the relay and sends `join`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayJob {
    pub room: RoomId,
    pub join: Vec<u8>,
}

/// What a relay frame leads to: frames to send back, and whether the room is done with.
#[derive(Debug, Default)]
pub struct RelayStep {
    pub send: Vec<Vec<u8>>,
    pub done: bool,
    pub events: Vec<Event>,
}

/// What a link needs of the other end.
struct Peer {
    identity: PublicIdentity,
    static_key: EncapsulationKey,
    psk: SecretBytes<32>,
}

impl Device {
    /// The rooms to be in: those of calls.
    pub fn relays(&mut self) -> Result<Vec<RelayJob>, DeviceError> {
        self.call_jobs()
    }

    /// The relay said *ready*.
    pub fn relay_ready(&mut self, room: &RoomId) -> Result<RelayStep, DeviceError> {
        self.call_ready(room)
    }

    /// A frame the relay passed on from the other end.
    pub fn relay_frame(&mut self, room: &RoomId, frame: &[u8]) -> Result<RelayStep, DeviceError> {
        self.call_frame(room, frame)
    }

    /// The relay connection ended.
    pub fn relay_closed(&mut self, room: &RoomId) {
        self.call_closed(room);
    }

    /// Message 1 of a contact link over a relay room (§15.3), as its initiator.
    pub(crate) fn start_link(&self, contact: ContactId) -> Result<(Initiator, Vec<u8>), DeviceError> {
        let peer = self.peer(contact)?;
        let me = self.own()?.session.identity.public();
        let tag_key = TagKey::derive(&peer.psk, &me, &peer.identity)?;
        let tag = tag_key.tag(epoch_at((now_ms() / 1000) as u64), &random::array()?);
        Ok(Initiator::start(&self.local_keys(0)?, &remote(&peer), &tag)?)
    }

    /// Message 3, from the responder's message 2: the link session.
    pub(crate) fn finish_link(&self, initiator: Initiator, frame: &[u8]) -> Result<(Session, Vec<u8>), DeviceError> {
        let (established, third) = initiator.finish(&self.local_keys(0)?, frame, &[])?;
        Ok((established.session, third))
    }

    /// Message 2, from the initiator's message 1.
    pub(crate) fn answer_link(&self, contact: ContactId, frame: &[u8]) -> Result<(Responder, Vec<u8>), DeviceError> {
        let peer = self.peer(contact)?;
        // Our static key the initiator used may be one of our older ones.
        for index in 0..self.own()?.static_keys.len() {
            if let Ok(answer) = Responder::respond(&self.local_keys(index)?, &remote(&peer), frame, &[]) {
                return Ok(answer);
            }
        }
        Err(DeviceError::NoSuch)
    }

    /// Our link keys with our static key number `index`, newest first.
    fn local_keys(&self, index: usize) -> Result<LocalKeys, DeviceError> {
        let own = self.own()?;
        let (_, key) = own.static_keys.get(index).ok_or(DeviceError::NoSuch)?;
        Ok(LocalKeys {
            identity: own.session.identity.public(),
            static_kem: DecapsulationKey::from_seed(key.seed().clone())?,
        })
    }

    fn peer(&self, contact: ContactId) -> Result<Peer, DeviceError> {
        let (identity, static_key, psk, blocked): (Vec<u8>, Vec<u8>, Zeroizing<Vec<u8>>, bool) = self
            .db
            .query_row(
                "SELECT identity, static_key, psk, blocked FROM contacts WHERE id = ?1",
                [contact],
                |row| Ok((row.get(0)?, row.get(1)?, Zeroizing::new(row.get(2)?), row.get(3)?)),
            )
            .optional()?
            .ok_or(DeviceError::NoSuch)?;
        if blocked {
            return Err(DeviceError::Blocked);
        }
        Ok(Peer {
            identity: PublicIdentity::from_bytes(identity.try_into().map_err(|_| DeviceError::NoSuch)?),
            static_key: EncapsulationKey::from_bytes(&static_key)?,
            psk: SecretBytes::from_slice(&psk)?,
        })
    }
}

fn remote(peer: &Peer) -> RemoteKeys {
    RemoteKeys {
        identity: peer.identity,
        static_kem: peer.static_key.clone(),
        link_psk: peer.psk.clone(),
    }
}
