//! Calls between two contacts over a relay room (protocol §17.1).
//!
//! The caller mails an invite and opens a room; the callee's device joins at once if it takes the
//! call, and the two run a contact link over the room, as for files. The call itself is AirChat's
//! (§8.5, §8.6), from the shared `airchat-media` crate: its records go over that link unchanged.
//!
//! The platform carries the room's frames as for files ([`Device::relays`], [`Device::relay_ready`],
//! [`Device::relay_frame`]); what the call wants sent at other times (audio, video, a hang up, a
//! timeout) comes back as a [`CallStep`]. It calls [`Device::call_tick`] every second while a call
//! is on.

use airchat_media::{Allowed, Effects, Event as MediaEvent, MediaError};
use airchat_protocol::{
    chat::{ChatMessage, StreamId, VideoState},
    crypto::random,
    link::{Initiator, Record, Responder, Session},
    relay::{Invite, Join, Purpose, RoomId, TOKEN_LEN},
};
use zeroize::Zeroizing;

use crate::{
    account::Transport,
    device::{Device, DeviceError, now_ms},
    group_calls::ROOM,
    mailbox::{ContactId, Event},
    transfer::{RelayJob, RelayStep},
};

/// A callee's room that gives no offer within this long is a missed call (§17.1).
const MISSED_MS: i64 = 60_000;

/// What a call wants done now: frames to send in rooms, rooms to leave, and events.
#[derive(Debug, Default)]
pub struct CallStep {
    pub send: Vec<(RoomId, Vec<u8>)>,
    pub close: Vec<RoomId>,
    pub events: Vec<Event>,
}

/// The room of one call.
pub(crate) struct CallRoom {
    contact: ContactId,
    id: StreamId,
    token: Zeroizing<[u8; TOKEN_LEN]>,
    opener: bool,
    created_at: i64,
    link: Link,
    /// The call's records for the contact until the link is up.
    pending: Vec<ChatMessage>,
}

/// A link's next state, and the record a frame carried once it is open.
type Advanced = (Link, Option<Zeroizing<Vec<u8>>>);

enum Link {
    /// Not in the room yet.
    Idle,
    Initiated(Initiator),
    Waiting,
    Responded(Responder),
    Open(Session),
}

impl Device {
    /// Calls a contact, with the camera on for a video call: the invite is mailed and the room
    /// listed in [`Device::relays`]. Returns the call's stream id.
    pub fn start_call(
        &mut self,
        transport: &dyn Transport,
        contact: ContactId,
        video: bool,
    ) -> Result<StreamId, DeviceError> {
        self.own()?;
        if self.contact_blocked(contact)? {
            return Err(DeviceError::Blocked);
        }
        let id = random::array::<16>()?;
        let effects = self.media.start_call(contact, id, video).map_err(media_error)?;
        let invite = Invite::new(2, Purpose::Call, id)?;
        self.queue(contact, &ChatMessage::RelayInvite(invite.clone()))?;
        self.calls.insert(
            invite.room,
            CallRoom {
                contact,
                id,
                token: invite.token.clone(),
                opener: true,
                created_at: now_ms(),
                link: Link::Idle,
                pending: Vec::new(),
            },
        );
        // Nothing to send yet: the offer waits for the link.
        let step = self.apply(effects);
        self.call_events.extend(step.events);
        let _ = self.flush(transport);
        Ok(id)
    }

    /// Answers the call ringing here.
    pub fn answer_call(&mut self, id: StreamId) -> Result<CallStep, DeviceError> {
        if let Some(step) = self.answer_group_call(id) {
            return Ok(step);
        }
        let effects = self.media.answer_call(id).map_err(media_error)?;
        Ok(self.apply(effects))
    }

    /// Hangs up, cancels, or declines a call.
    pub fn hang_up(&mut self, id: StreamId) -> CallStep {
        let effects = self.media.hang_up(id);
        self.apply(effects)
    }

    /// Turns this device's camera on, off, or paused in a call.
    pub fn set_camera(&mut self, id: StreamId, state: VideoState) -> Result<CallStep, DeviceError> {
        let effects = if let Some(call) = self.group_call.as_mut().filter(|c| c.stream == id) {
            // Answered but not in the room yet: the others hear of it once it is.
            call.camera = state;
            if !call.joined {
                return Ok(CallStep::default());
            }
            self.media.set_group_camera(id, state)
        } else {
            self.media.set_camera(id, state)
        }
        .map_err(media_error)?;
        Ok(self.apply(effects))
    }

    /// A 20 ms Opus packet of this device's microphone.
    pub fn call_audio(&mut self, id: StreamId, packet: &[u8]) -> CallStep {
        let send = self.media.audio(id, packet);
        self.apply(Effects {
            send,
            actions: Vec::new(),
        })
    }

    /// An encoded frame of this device's camera (H.264, Annex B).
    pub fn call_video(
        &mut self,
        id: StreamId,
        key: bool,
        rotation: u8,
        size: (u16, u16),
        frame: &[u8],
    ) -> Result<CallStep, DeviceError> {
        let send = self.media.video(id, key, rotation, size, frame).map_err(media_error)?;
        Ok(self.apply(Effects {
            send,
            actions: Vec::new(),
        }))
    }

    /// The platform cannot decode the video of `from` (the contact, or a group call's participant)
    /// from here on: ask for a key frame.
    pub fn request_key_frame(&mut self, id: StreamId, from: ContactId) -> Result<CallStep, DeviceError> {
        let effects = if self.group_call.as_ref().is_some_and(|c| c.stream == id) {
            self.media.request_member_key_frame(id, from)
        } else {
            self.media.request_key_frame(id)
        }
        .map_err(media_error)?;
        Ok(self.apply(effects))
    }

    /// Once a second while a call is on: gives up calls unanswered or cut off too long, notes
    /// missed calls, and hands over what happened in rooms meanwhile.
    pub fn call_tick(&mut self) -> CallStep {
        self.call_tick_at(now_ms())
    }

    pub(crate) fn call_tick_at(&mut self, now: i64) -> CallStep {
        let effects = self.media.tick(u64::try_from(now / 1000).unwrap_or(0));
        let mut step = self.apply(effects);
        let missed: Vec<RoomId> = self
            .calls
            .iter()
            .filter(|(_, call)| {
                !call.opener && !matches!(call.link, Link::Open(_)) && now - call.created_at > MISSED_MS
            })
            .map(|(room, _)| *room)
            .collect();
        for room in missed {
            if let Some(call) = self.calls.remove(&room) {
                step.close.push(room);
                step.events.push(Event::CallMissed { contact: call.contact });
            }
        }
        let mut events = std::mem::take(&mut self.call_events);
        events.append(&mut step.events);
        step.events = events;
        let mut frames = std::mem::take(&mut self.call_frames);
        frames.append(&mut step.send);
        step.send = frames;
        step
    }

    /// An invite to a call, from a contact's mail: its room is joined at once, unless a call is on.
    pub(crate) fn take_call_invite(&mut self, contact: ContactId, invite: &Invite) -> Vec<Event> {
        if invite.size != 2
            || !self.calls.is_empty()
            || self.group_call.is_some()
            || self.media.call_contact(invite.reference).is_some()
        {
            return Vec::new();
        }
        self.calls.insert(
            invite.room,
            CallRoom {
                contact,
                id: invite.reference,
                token: invite.token.clone(),
                opener: false,
                created_at: now_ms(),
                link: Link::Idle,
                pending: Vec::new(),
            },
        );
        vec![Event::RelayWanted]
    }

    /// The call rooms not joined yet: the caller waits a minute for the callee, who joins at once.
    pub(crate) fn call_jobs(&self) -> Result<Vec<RelayJob>, DeviceError> {
        let mut jobs = Vec::new();
        for (room, call) in &self.calls {
            if matches!(call.link, Link::Idle) {
                let join = Join::new(*room, call.token.clone(), 2, 1)?;
                jobs.push(RelayJob {
                    room: *room,
                    join: join.encode(),
                });
            }
        }
        jobs.extend(self.group_call_job()?);
        Ok(jobs)
    }

    /// The call's room is ready: the caller starts the link.
    pub(crate) fn call_ready(&mut self, room: &RoomId) -> Result<RelayStep, DeviceError> {
        if self.is_group_call_room(room) {
            return self.group_call_ready();
        }
        let (contact, opener) = match self.calls.get(room) {
            Some(call) => (call.contact, call.opener),
            None => return Ok(done()),
        };
        let mut step = RelayStep::default();
        let link = if opener {
            let (initiator, first) = self.start_link(contact)?;
            step.send.push(first);
            Link::Initiated(initiator)
        } else {
            Link::Waiting
        };
        if let Some(call) = self.calls.get_mut(room) {
            call.link = link;
        }
        Ok(step)
    }

    /// A frame in a call's room: the link's handshake, then the call's records.
    pub(crate) fn call_frame(&mut self, room: &RoomId, frame: &[u8]) -> Result<RelayStep, DeviceError> {
        if self.is_group_call_room(room) {
            return self.group_call_frame(frame);
        }
        let Some(call) = self.calls.get_mut(room) else {
            return Ok(done());
        };
        let contact = call.contact;
        let link = std::mem::replace(&mut call.link, Link::Idle);
        let was_open = matches!(link, Link::Open(_));
        let mut step = RelayStep::default();
        let Ok(Some((link, payload))) = self.advance_link(contact, link, frame, &mut step) else {
            // The link failed or the other end closed it.
            self.calls.remove(room);
            let effects = self.media.unlinked(contact);
            let more = self.apply(effects);
            self.call_frames.extend(more.send);
            step.events.extend(more.events);
            step.done = true;
            return Ok(step);
        };
        let now_open = !was_open && matches!(link, Link::Open(_));
        let Some(call) = self.calls.get_mut(room) else {
            return Ok(done());
        };
        call.link = link;
        if now_open {
            // The call goes on over the link, and what waited for it goes first.
            let pending = std::mem::take(&mut call.pending);
            if let Link::Open(session) = &mut call.link {
                for message in &pending {
                    step.send.push(seal(session, message)?);
                }
            }
            self.media.linked(contact);
        }
        let Some(payload) = payload else {
            return Ok(step);
        };
        let Ok(Some(message)) = ChatMessage::decode(&payload) else {
            return Ok(step);
        };
        let allowed = Allowed {
            calls: !self.contact_blocked(contact)?,
            instant_voice: false,
        };
        let effects = self.media.receive(contact, message, allowed);
        let out = self.apply(effects);
        for (to, frame) in out.send {
            if to == *room {
                step.send.push(frame);
            } else {
                self.call_frames.push((to, frame));
            }
        }
        step.done = out.close.contains(room);
        step.events.extend(out.events);
        Ok(step)
    }

    /// The call's relay connection ended: the call waits a while, then ends as lost (§17.1).
    pub(crate) fn call_closed(&mut self, room: &RoomId) {
        if self.is_group_call_room(room) {
            return self.group_call_closed();
        }
        let Some(call) = self.calls.remove(room) else {
            return;
        };
        if matches!(call.link, Link::Open(_)) {
            let effects = self.media.unlinked(call.contact);
            let step = self.apply(effects);
            self.call_frames.extend(step.send);
            self.call_events.extend(step.events);
        } else if !call.opener {
            self.call_events.push(Event::CallMissed { contact: call.contact });
        }
    }

    /// The link's next state, and the record a frame carried once it is open; `None` when the
    /// other end closed it.
    fn advance_link(
        &mut self,
        contact: ContactId,
        link: Link,
        frame: &[u8],
        step: &mut RelayStep,
    ) -> Result<Option<Advanced>, DeviceError> {
        Ok(Some(match link {
            Link::Idle => return Ok(None),
            Link::Initiated(initiator) => {
                let (session, third) = self.finish_link(initiator, frame)?;
                step.send.push(third);
                (Link::Open(session), None)
            }
            Link::Waiting => {
                let (responder, second) = self.answer_link(contact, frame)?;
                step.send.push(second);
                (Link::Responded(responder), None)
            }
            Link::Responded(responder) => (Link::Open(responder.finish(frame)?.session), None),
            Link::Open(mut session) => match session.open(frame)? {
                Record::Close => return Ok(None),
                Record::Data(payload) => (Link::Open(session), Some(Zeroizing::new(payload.to_vec()))),
            },
        }))
    }

    /// Sends what the call logic wants sent over the rooms of its contacts (holding it until a link
    /// is up), leaves the room of a call that ended, and reports the events.
    pub(crate) fn apply(&mut self, effects: Effects) -> CallStep {
        let mut step = CallStep::default();
        for (contact, message) in effects.send {
            // A group call's one link is its room (§17.2).
            if contact == ROOM {
                step.send.extend(self.seal_for_room(message));
                continue;
            }
            let Some((room, call)) = self.calls.iter_mut().find(|(_, call)| call.contact == contact) else {
                continue;
            };
            match &mut call.link {
                Link::Open(session) => {
                    if let Ok(frame) = seal(session, &message) {
                        step.send.push((*room, frame));
                    }
                }
                _ => call.pending.push(message),
            }
        }
        for action in effects.actions {
            // A group call that ended: its room goes.
            if let MediaEvent::CallEnded { id, .. } = &action
                && self.group_call.as_ref().is_some_and(|c| c.stream == *id)
                && let Some(call) = self.group_call.take()
            {
                if call.joined {
                    step.close.push(call.room);
                }
                step.events.push(Event::Call(action));
                continue;
            }
            match &action {
                MediaEvent::GroupCallRinging { id, group, .. } => {
                    step.events.push(Event::GroupCallRinging {
                        group: *group,
                        call: *id,
                        video: self.group_call_video,
                    });
                    continue;
                }
                MediaEvent::GroupCallChanged { id, participants } => {
                    let members = self
                        .group_call
                        .as_ref()
                        .map(|c| participants.iter().filter_map(|&p| Some((p, c.address(p)?))).collect())
                        .unwrap_or_default();
                    step.events.push(Event::GroupCallChanged { call: *id, members });
                    continue;
                }
                _ => {}
            }
            if let MediaEvent::CallEnded { id, .. } = &action
                && let Some(room) = self
                    .calls
                    .iter()
                    .find(|(_, call)| call.id == *id)
                    .map(|(room, _)| *room)
                && let Some(mut call) = self.calls.remove(&room)
            {
                if let Link::Open(session) = &mut call.link
                    && let Ok(close) = session.seal_close()
                {
                    step.send.push((room, close));
                }
                step.close.push(room);
            }
            step.events.push(Event::Call(action));
        }
        step
    }

    fn contact_blocked(&self, contact: ContactId) -> Result<bool, DeviceError> {
        use rusqlite::OptionalExtension;
        self.db
            .query_row("SELECT blocked FROM contacts WHERE id = ?1", [contact], |row| {
                row.get(0)
            })
            .optional()?
            .ok_or(DeviceError::NoSuch)
    }
}

fn seal(session: &mut Session, message: &ChatMessage) -> Result<Vec<u8>, DeviceError> {
    let payload = Zeroizing::new(message.encode().map_err(|_| DeviceError::InvalidMessage)?);
    Ok(session.seal(&payload)?)
}

fn done() -> RelayStep {
    RelayStep {
        done: true,
        ..RelayStep::default()
    }
}

fn media_error(error: MediaError) -> DeviceError {
    match error {
        MediaError::Busy | MediaError::FloorTaken => DeviceError::Busy,
        MediaError::NoSuchStream => DeviceError::NoSuch,
        MediaError::FrameTooLarge => DeviceError::InvalidMessage,
    }
}

#[cfg(test)]
mod tests {
    use airchat_protocol::chat::EndReason;

    use super::*;
    use crate::{
        mailbox::tests::{connect, pair},
        testing::Server,
    };

    /// Two devices in one room: passes each one's frames to the other until neither sends more.
    struct Room {
        id: RoomId,
        to_a: Vec<Vec<u8>>,
        to_b: Vec<Vec<u8>>,
        events_a: Vec<Event>,
        events_b: Vec<Event>,
    }

    impl Room {
        fn open(a: &mut Device, b: &mut Device) -> Self {
            let (jobs_a, jobs_b) = (a.relays().unwrap(), b.relays().unwrap());
            assert_eq!(jobs_a.len(), 1);
            assert_eq!(jobs_b.len(), 1);
            assert_eq!(jobs_a[0].room, jobs_b[0].room);
            // A call's room waits a minute (§17.1).
            assert_eq!(&jobs_a[0].join[jobs_a[0].join.len() - 2..], &1u16.to_be_bytes());
            let id = jobs_a[0].room;
            let mut room = Self {
                id,
                to_b: a.relay_ready(&id).unwrap().send,
                to_a: b.relay_ready(&id).unwrap().send,
                events_a: Vec::new(),
                events_b: Vec::new(),
            };
            room.pump(a, b);
            room
        }

        fn pump(&mut self, a: &mut Device, b: &mut Device) {
            while !(self.to_a.is_empty() && self.to_b.is_empty()) {
                for frame in std::mem::take(&mut self.to_b) {
                    let step = b.relay_frame(&self.id, &frame).unwrap();
                    self.to_a.extend(step.send);
                    self.events_b.extend(step.events);
                }
                for frame in std::mem::take(&mut self.to_a) {
                    let step = a.relay_frame(&self.id, &frame).unwrap();
                    self.to_b.extend(step.send);
                    self.events_a.extend(step.events);
                }
            }
        }

        /// What one side's call step sends, carried to the other.
        fn sent_by_a(&mut self, step: CallStep, a: &mut Device, b: &mut Device) {
            self.events_a.extend(step.events);
            self.to_b.extend(step.send.into_iter().map(|(_, frame)| frame));
            self.pump(a, b);
        }

        fn sent_by_b(&mut self, step: CallStep, a: &mut Device, b: &mut Device) {
            self.events_b.extend(step.events);
            self.to_a.extend(step.send.into_iter().map(|(_, frame)| frame));
            self.pump(a, b);
        }
    }

    fn calls(events: &[Event]) -> Vec<MediaEvent> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Call(MediaEvent::Audio { .. }) => None,
                Event::Call(event) => Some(event.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_call_rings_is_answered_carries_audio_and_ends() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        let id = ayla.start_call(&server, to_berk, false).unwrap();
        assert!(matches!(
            ayla.start_call(&server, to_berk, false),
            Err(DeviceError::Busy)
        ));
        assert!(connect(&server, &mut berk).contains(&Event::RelayWanted));
        let mut room = Room::open(&mut ayla, &mut berk);
        assert_eq!(
            calls(&room.events_b),
            [MediaEvent::CallRinging {
                id,
                contact: to_ayla,
                video: false
            }]
        );
        assert_eq!(calls(&room.events_a), [MediaEvent::CallReached { id }]);

        let step = berk.answer_call(id).unwrap();
        room.sent_by_b(step, &mut ayla, &mut berk);
        assert!(calls(&room.events_a).contains(&MediaEvent::CallAccepted { id }));

        let step = ayla.call_audio(id, &[0x5a; 80]);
        room.sent_by_a(step, &mut ayla, &mut berk);
        let heard: Vec<Vec<u8>> = room
            .events_b
            .iter()
            .filter_map(|e| match e {
                Event::Call(MediaEvent::Audio { packet, from, .. }) if *from == to_ayla => Some(packet.to_vec()),
                _ => None,
            })
            .collect();
        assert_eq!(heard, [vec![0x5a; 80]]);

        let step = berk.hang_up(id);
        assert_eq!(step.close, [room.id]);
        room.sent_by_b(step, &mut ayla, &mut berk);
        assert!(calls(&room.events_a).contains(&MediaEvent::CallEnded {
            id,
            reason: EndReason::HungUp
        }));
        // Both rooms are gone, and a new call can start.
        assert!(ayla.relays().unwrap().is_empty() && berk.relays().unwrap().is_empty());
        assert!(ayla.start_call(&server, to_berk, true).is_ok());
    }

    #[test]
    fn a_call_nobody_takes_ends_and_shows_as_missed() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        let id = ayla.start_call(&server, to_berk, false).unwrap();
        let now = now_ms();
        ayla.call_tick_at(now);
        let step = ayla.call_tick_at(now + 46_000);
        assert_eq!(
            calls(&step.events),
            [MediaEvent::CallEnded {
                id,
                reason: EndReason::NoAnswer
            }]
        );
        assert_eq!(step.close.len(), 1);
        // Berk's device comes back later: the room it joins never gets ready.
        assert!(connect(&server, &mut berk).contains(&Event::RelayWanted));
        assert_eq!(berk.relays().unwrap().len(), 1);
        let step = berk.call_tick_at(now_ms() + 61_000);
        assert_eq!(step.events, [Event::CallMissed { contact: to_ayla }]);
        assert!(berk.relays().unwrap().is_empty());
    }
}
