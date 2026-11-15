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
/// A call whose room connection dropped joins the room again for this long, then ends as lost.
pub(crate) const RECONNECT_MS: i64 = 60_000;
/// The media logic ends a call this long after it is told the link is gone.
const MEDIA_GRACE_MS: i64 = airchat_media::LINK_GRACE_SECS as i64 * 1000;

/// What a call wants done now: frames to send in rooms, rooms to leave, and events.
#[derive(Debug, Default)]
pub struct CallStep {
    pub send: Vec<(RoomId, Vec<u8>)>,
    pub close: Vec<RoomId>,
    pub events: Vec<Event>,
}

/// The room of one call, or of a talk (§17.3).
pub(crate) struct CallRoom {
    pub(crate) contact: ContactId,
    pub(crate) id: StreamId,
    pub(crate) token: Zeroizing<[u8; TOKEN_LEN]>,
    pub(crate) opener: bool,
    pub(crate) created_at: i64,
    pub(crate) link: Link,
    /// The call's records for the contact until the link is up.
    pub(crate) pending: Vec<ChatMessage>,
    /// When the room's connection dropped mid-call: until the link is up again, both join the
    /// room again; audio and video are dropped meanwhile.
    pub(crate) lost_at: Option<i64>,
    /// A talk's room: it rings nothing, misses nothing, and is not joined again.
    pub(crate) talk: bool,
}

/// A link's next state, and the record a frame carried once it is open.
type Advanced = (Link, Option<Zeroizing<Vec<u8>>>);

pub(crate) enum Link {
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
                lost_at: None,
                talk: false,
            },
        );
        self.log_call(&id, Some(contact), None, true, video);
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
        self.log_call_answered(&id);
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
        // Back too late: the media logic is told the link is gone, and ends the call as lost once
        // its grace is over, at the end of ours.
        let gone: Vec<ContactId> = self
            .calls
            .values()
            .filter(|call| call.lost_at.is_some_and(|at| now - at >= RECONNECT_MS - MEDIA_GRACE_MS))
            .map(|call| call.contact)
            .collect();
        let mut effects = Effects::default();
        for contact in gone {
            let more = self.media.unlinked(contact);
            effects.send.extend(more.send);
            effects.actions.extend(more.actions);
        }
        let mut step = self.apply(effects);
        step.events.extend(self.group_call_reconnect_tick(now));
        let effects = self.media.tick(u64::try_from(now / 1000).unwrap_or(0));
        let more = self.apply(effects);
        step.send.extend(more.send);
        step.close.extend(more.close);
        step.events.extend(more.events);
        let missed: Vec<RoomId> = self
            .calls
            .iter()
            .filter(|(_, call)| {
                !call.opener
                    && !call.talk
                    && call.lost_at.is_none()
                    && !matches!(call.link, Link::Open(_))
                    && now - call.created_at > MISSED_MS
            })
            .map(|(room, _)| *room)
            .collect();
        for room in missed {
            if let Some(call) = self.calls.remove(&room) {
                step.close.push(room);
                self.log_missed_call(&call.id, call.contact);
                step.events.push(Event::CallMissed { contact: call.contact });
            }
        }
        // A talk's room that never got going goes quietly.
        let stale: Vec<RoomId> = self
            .calls
            .iter()
            .filter(|(_, call)| call.talk && !matches!(call.link, Link::Open(_)) && now - call.created_at > MISSED_MS)
            .map(|(room, _)| *room)
            .collect();
        for room in stale {
            self.calls.remove(&room);
            step.close.push(room);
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
            || self.calls.values().any(|c| !c.talk)
            || self.group_call.is_some()
            || self.media.call_contact(invite.reference).is_some()
        {
            return Vec::new();
        }
        // A call ends talks with the contact: their room goes, so the call's records find theirs.
        self.calls.retain(|_, c| !(c.talk && c.contact == contact));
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
                lost_at: None,
                talk: false,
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
            call.lost_at = None;
            if call.talk && call.opener {
                step.events.push(Event::TalkLive { talk: call.id });
            }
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
        let blocked = self.contact_blocked(contact)?;
        let allowed = Allowed {
            calls: !blocked,
            instant_voice: !blocked && self.talk_listener == Some(contact),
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

    /// The call's relay connection ended: mid-call, both join the room again for a minute, and the
    /// link starts anew (§17.1); else the call never got going.
    pub(crate) fn call_closed(&mut self, room: &RoomId) {
        if self.is_group_call_room(room) {
            return self.group_call_closed();
        }
        let Some(call) = self.calls.get_mut(room) else {
            return;
        };
        if call.talk {
            // A talk is not taken back to its room: it ends as lost, or never began.
            let (contact, open) = (call.contact, matches!(call.link, Link::Open(_)));
            self.calls.remove(room);
            if open {
                let effects = self.media.unlinked(contact);
                let step = self.apply(effects);
                self.call_frames.extend(step.send);
                self.call_events.extend(step.events);
            }
            return;
        }
        if matches!(call.link, Link::Open(_)) || call.lost_at.is_some() {
            call.lost_at.get_or_insert(now_ms());
            call.link = Link::Idle;
            call.pending.clear();
            self.call_events.push(Event::RelayWanted);
            return;
        }
        let Some(call) = self.calls.remove(room) else {
            return;
        };
        if !call.opener {
            self.log_missed_call(&call.id, call.contact);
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
            // A talk's records go to its own room: one to the contact may still be closing.
            let stream = match &message {
                ChatMessage::TalkStart { id } | ChatMessage::TalkEnd { id, .. } => Some(*id),
                ChatMessage::Audio { stream, .. } => Some(*stream),
                _ => None,
            };
            let Some((room, call)) = self
                .calls
                .iter_mut()
                .find(|(_, call)| call.contact == contact && stream.is_none_or(|s| s == call.id))
            else {
                continue;
            };
            match &mut call.link {
                Link::Open(session) => {
                    if let Ok(frame) = seal(session, &message) {
                        step.send.push((*room, frame));
                    }
                }
                // Reconnecting: what is said meanwhile is not heard later.
                _ if call.lost_at.is_some()
                    && matches!(message, ChatMessage::Audio { .. } | ChatMessage::Video { .. }) => {}
                // A talk's first seconds wait for the link; beyond them, live makes no sense.
                _ if call.talk
                    && matches!(message, ChatMessage::Audio { .. })
                    && call.pending.len() >= crate::talks::MAX_PENDING => {}
                _ => call.pending.push(message),
            }
        }
        for action in effects.actions {
            match &action {
                MediaEvent::CallRinging { id, contact, video } => {
                    self.log_call(id, Some(*contact), None, false, *video)
                }
                MediaEvent::CallAccepted { id } => self.log_call_answered(id),
                MediaEvent::CallEnded { id, reason } => self.log_call_ended(id, *reason),
                MediaEvent::GroupCallRinging { id, group, .. } => {
                    self.log_call(id, None, Some(*group), false, self.group_call_video);
                }
                // Our group call, or one answered here, is on once someone else is in it.
                MediaEvent::GroupCallChanged { id, participants }
                    if !participants.is_empty() && self.group_call.as_ref().is_some_and(|c| c.wants_join) =>
                {
                    self.log_call_answered(id);
                }
                _ => {}
            }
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
            // A call or a talk that ended: its room goes.
            if let MediaEvent::CallEnded { id, .. } | MediaEvent::TalkEnded { id, .. } = &action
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

    pub(crate) fn contact_blocked(&self, contact: ContactId) -> Result<bool, DeviceError> {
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

pub(crate) fn media_error(error: MediaError) -> DeviceError {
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
        call_log::CallKind,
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
        // Both log it: Ayla's call out, Berk's call in, each with how long it went on.
        let (out, taken) = (&ayla.call_log().unwrap()[0], &berk.call_log().unwrap()[0]);
        assert_eq!(
            (out.kind, out.contact, out.video),
            (CallKind::Outgoing, Some(to_berk), false)
        );
        assert_eq!((taken.kind, taken.contact), (CallKind::Incoming, Some(to_ayla)));
        assert!(out.duration_ms >= 0 && taken.duration_ms >= 0);
        // Both rooms are gone, and a new call can start.
        assert!(ayla.relays().unwrap().is_empty() && berk.relays().unwrap().is_empty());
        assert!(ayla.start_call(&server, to_berk, true).is_ok());
    }

    /// Ayla calls Berk, who answers: the call is on, over `room`.
    fn talking(server: &Server) -> (Device, Device, StreamId, Room) {
        let ((_a, mut ayla), (_b, mut berk), to_berk, _) = pair(server);
        let id = ayla.start_call(server, to_berk, false).unwrap();
        connect(server, &mut berk);
        let mut room = Room::open(&mut ayla, &mut berk);
        let step = berk.answer_call(id).unwrap();
        room.sent_by_b(step, &mut ayla, &mut berk);
        (ayla, berk, id, room)
    }

    #[test]
    fn a_call_whose_room_drops_joins_it_again_and_goes_on() {
        let server = Server::new();
        let (mut ayla, mut berk, id, room) = talking(&server);
        // The connection drops on both sides: each joins the same room again.
        ayla.relay_closed(&room.id);
        berk.relay_closed(&room.id);
        let now = now_ms();
        assert!(ayla.call_tick_at(now).events.contains(&Event::RelayWanted));
        assert!(berk.call_tick_at(now).events.contains(&Event::RelayWanted));
        // Said meanwhile: not heard later.
        assert!(ayla.call_audio(id, &[1; 80]).send.is_empty());
        // Half a minute away: past the media logic's own grace (20 s), the call is still on.
        for device in [&mut ayla, &mut berk] {
            assert!(calls(&device.call_tick_at(now + 30_000).events).is_empty());
        }
        let mut room = Room::open(&mut ayla, &mut berk);
        let step = ayla.call_audio(id, &[0x5a; 80]);
        room.sent_by_a(step, &mut ayla, &mut berk);
        let heard: Vec<Vec<u8>> = room
            .events_b
            .iter()
            .filter_map(|e| match e {
                Event::Call(MediaEvent::Audio { packet, .. }) => Some(packet.to_vec()),
                _ => None,
            })
            .collect();
        assert_eq!(heard, [vec![0x5a; 80]]);
        // Long after: the call is still on.
        assert!(calls(&ayla.call_tick_at(now + 90_000).events).is_empty());
    }

    #[test]
    fn a_call_away_from_its_room_a_minute_ends_as_lost() {
        let server = Server::new();
        let (mut ayla, _berk, id, room) = talking(&server);
        ayla.relay_closed(&room.id);
        let now = now_ms();
        assert!(calls(&ayla.call_tick_at(now + 41_000).events).is_empty());
        assert_eq!(ayla.relays().unwrap().len(), 1, "still trying");
        let step = ayla.call_tick_at(now + 61_000);
        assert_eq!(
            calls(&step.events),
            [MediaEvent::CallEnded {
                id,
                reason: EndReason::Lost
            }]
        );
        assert!(ayla.relays().unwrap().is_empty());
    }

    fn talk_events(events: &[Event]) -> Vec<MediaEvent> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Call(event @ (MediaEvent::TalkStarted { .. } | MediaEvent::TalkEnded { .. })) => {
                    Some(event.clone())
                }
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_talk_plays_live_while_the_contact_listens() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, to_ayla) = pair(&server);
        berk.set_talk_listener(Some(to_ayla));
        let id = ayla.start_talk(&server, to_berk).unwrap();
        assert!(connect(&server, &mut berk).contains(&Event::RelayWanted));
        let mut room = Room::open(&mut ayla, &mut berk);
        assert!(room.events_a.contains(&Event::TalkLive { talk: id }));
        assert_eq!(
            talk_events(&room.events_b),
            [MediaEvent::TalkStarted { id, contact: to_ayla }]
        );
        let step = ayla.call_audio(id, &[0x5a; 80]);
        room.sent_by_a(step, &mut ayla, &mut berk);
        assert!(
            room.events_b
                .iter()
                .any(|e| matches!(e, Event::Call(MediaEvent::Audio { stream, .. }) if *stream == id))
        );
        let step = ayla.end_talk(id);
        assert_eq!(step.close, [room.id]);
        room.sent_by_a(step, &mut ayla, &mut berk);
        assert!(talk_events(&room.events_b).contains(&MediaEvent::TalkEnded {
            id,
            reason: EndReason::HungUp
        }));
        // Both rooms are gone; a talk is no call, and leaves none in the log.
        assert!(ayla.relays().unwrap().is_empty() && berk.relays().unwrap().is_empty());
        assert!(ayla.call_log().unwrap().is_empty() && berk.call_log().unwrap().is_empty());
    }

    #[test]
    fn a_talk_the_contact_does_not_listen_to_is_turned_down_and_misses_nothing() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, _) = pair(&server);
        let id = ayla.start_talk(&server, to_berk).unwrap();
        connect(&server, &mut berk);
        let room = Room::open(&mut ayla, &mut berk);
        // Berk's conversation with Ayla is not on screen: not allowed, and Ayla's room goes.
        assert!(talk_events(&room.events_a).contains(&MediaEvent::TalkEnded {
            id,
            reason: EndReason::NotAllowed
        }));
        assert!(ayla.relays().unwrap().is_empty());
        // Berk's room is left when Ayla's side closes; then nothing is missed.
        berk.relay_closed(&room.id);
        let step = berk.call_tick_at(now_ms() + 61_000);
        assert!(!step.events.iter().any(|e| matches!(e, Event::CallMissed { .. })));
        assert!(berk.relays().unwrap().is_empty() && berk.call_log().unwrap().is_empty());
    }

    #[test]
    fn a_talk_nobody_joins_goes_quietly() {
        let server = Server::new();
        let ((_a, mut ayla), (_b, mut berk), to_berk, _) = pair(&server);
        let id = ayla.start_talk(&server, to_berk).unwrap();
        ayla.end_talk(id);
        assert!(ayla.relays().unwrap().is_empty());
        // Berk's device comes back later: the room never gets ready, and goes without a trace.
        assert!(connect(&server, &mut berk).contains(&Event::RelayWanted));
        let step = berk.call_tick_at(now_ms() + 61_000);
        assert_eq!(step.close.len(), 1);
        assert!(!step.events.iter().any(|e| matches!(e, Event::CallMissed { .. })));
        assert!(berk.relays().unwrap().is_empty() && berk.call_log().unwrap().is_empty());
    }

    #[test]
    fn talk_settings_are_kept() {
        let server = Server::new();
        let ((_a, ayla), _, _, _) = pair(&server);
        assert_eq!(ayla.talk_settings().unwrap(), crate::talks::TalkSettings::default());
        let settings = crate::talks::TalkSettings {
            off_until: i64::MAX,
            hours: Some((22 * 60, 7 * 60)),
        };
        ayla.set_talk_settings(settings).unwrap();
        assert_eq!(ayla.talk_settings().unwrap(), settings);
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
        let (out, missed) = (&ayla.call_log().unwrap()[0], &berk.call_log().unwrap()[0]);
        assert_eq!((out.kind, out.duration_ms), (CallKind::Outgoing, 0));
        assert_eq!((missed.kind, missed.contact), (CallKind::Missed, Some(to_ayla)));
    }
}
