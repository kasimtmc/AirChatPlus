//! Group calls over one relay room (protocol §17.2): the caller invites every member in a group
//! message and joins the room; a member that answers joins it too, and the room passes each frame to
//! everyone in it. The call itself is AirChat's (§9.6, §9.9), from `airchat-media`, with the room
//! as its one link: nobody repeats what it hears, since everyone hears everyone.
//!
//! Frames are the call's records sealed under a key from the epoch's key; their nonce is an origin
//! picked at each join and a counter that never restarts under it.

use airchat_media::{CallSelf, GroupVoice};
use airchat_protocol::{
    chat::{ChatMessage, EndReason, StreamId, VideoState},
    crypto::{SecretBytes, random},
    group::{self, CALL_ORIGIN_LEN, Content, GroupId},
    identity::PublicIdentity,
    relay::{Invite, Join, Purpose, RoomId, TOKEN_LEN},
};
use zeroize::Zeroizing;

use crate::{
    account::Transport,
    calls::{CallStep, RECONNECT_MS},
    device::{Device, DeviceError, now_ms},
    groups::GroupRow,
    mailbox::{ContactId, Event},
    transfer::{RelayJob, RelayStep},
};

/// The room, as the media logic sees it: the one link of a group call. No contact has this row.
pub(crate) const ROOM: ContactId = i64::MIN;

/// The room of the group call this device is in, or that rings here.
pub(crate) struct GroupCallRoom {
    pub(crate) room: RoomId,
    token: Zeroizing<[u8; TOKEN_LEN]>,
    size: u8,
    pub(crate) group: GroupRow,
    group_id: GroupId,
    pub(crate) stream: StreamId,
    key: SecretBytes<32>,
    /// The members of the call's epoch, in roster order: a member's number in the call is its
    /// place here, from 1.
    members: Vec<(PublicIdentity, String)>,
    /// To be joined (ours, or answered), and joined (the relay said ready).
    pub(crate) wants_join: bool,
    pub(crate) joined: bool,
    /// This time in the room: the frames' origin, and their counter under it (§17.2).
    origin: [u8; CALL_ORIGIN_LEN],
    counter: u32,
    /// Records for the room until it is ready.
    pending: Vec<ChatMessage>,
    /// This device's camera, told the others once in the room.
    pub(crate) camera: VideoState,
    /// When the room's connection dropped: it is joined again for a while, and audio and video
    /// are dropped meanwhile.
    lost_at: Option<i64>,
    /// Whose frames come under each origin, from the presence they carry: a leave in the room
    /// names nobody.
    senders: Vec<([u8; CALL_ORIGIN_LEN], ContactId)>,
}

impl GroupCallRoom {
    /// Seals a record for the room. A counter never restarts under an origin: past the last, a
    /// new origin.
    fn seal(&mut self, record: &ChatMessage) -> Result<Vec<u8>, DeviceError> {
        if self.counter == u32::MAX {
            self.origin = random::array()?;
            self.counter = 0;
        }
        let bytes = Zeroizing::new(record.encode().map_err(|_| DeviceError::InvalidMessage)?);
        let frame = group::seal_call_frame(&self.key, &self.origin, self.counter, &bytes)?;
        self.counter += 1;
        Ok(frame)
    }

    /// A member's number in the call, from its identity key.
    fn number(&self, identity: &PublicIdentity) -> Option<ContactId> {
        self.members
            .iter()
            .position(|(member, _)| member == identity)
            .map(|place| place as ContactId + 1)
    }

    /// A member's address, from its number.
    pub(crate) fn address(&self, number: ContactId) -> Option<String> {
        let place = usize::try_from(number - 1).ok()?;
        self.members.get(place).map(|(_, address)| address.clone())
    }
}

impl Device {
    /// Calls a group: every member is invited in a group message, and the room is listed in
    /// [`Device::relays`]. Returns the call's stream id.
    pub fn start_group_call(
        &mut self,
        transport: &dyn Transport,
        group: GroupRow,
        video: bool,
    ) -> Result<StreamId, DeviceError> {
        if self.group_call.is_some() || !self.calls.is_empty() {
            return Err(DeviceError::Busy);
        }
        let newest = self.newest_epoch(group)?;
        let id = random::array::<16>()?;
        let size = u8::try_from(newest.roster.members().len()).map_err(|_| DeviceError::InvalidMessage)?;
        let invite = Invite::new(size, Purpose::Call, id)?;
        let me = self.call_self()?;
        let effects = self
            .media
            .start_group_call(newest.roster.group_id, group, id, &[ROOM], me)
            .map_err(|_| DeviceError::Busy)?;
        self.send_content(
            group,
            &newest,
            &Content::GroupCall {
                invite: invite.clone(),
                video,
            },
            None,
        )?;
        self.log_call(&id, None, Some(group), true, video);
        self.group_call = Some(GroupCallRoom {
            room: invite.room,
            token: invite.token.clone(),
            size,
            group,
            group_id: newest.roster.group_id,
            stream: id,
            key: group::call_key(&newest.key, &newest.roster.group_id, newest.epoch, &id)?,
            members: newest
                .roster
                .members()
                .iter()
                .map(|m| (m.identity, m.name.clone()))
                .collect(),
            wants_join: true,
            joined: false,
            origin: random::array()?,
            counter: 0,
            pending: Vec::new(),
            senders: Vec::new(),
            camera: VideoState::Off,
            lost_at: None,
        });
        let step = self.apply(effects);
        // Nobody is in it yet: that it is empty, handed over at the next tick, could come after
        // the first who join.
        let events = step
            .events
            .into_iter()
            .filter(|e| !matches!(e, Event::GroupCallChanged { .. }));
        self.call_events.extend(events);
        let _ = self.flush(transport);
        Ok(id)
    }

    /// An invite to a group call, from a member (§17.2): it rings here, unless a call is on.
    pub(crate) fn take_group_call_invite(
        &mut self,
        group: GroupRow,
        epoch: u64,
        invite: &Invite,
        video: bool,
    ) -> Result<Vec<Event>, DeviceError> {
        if invite.purpose != Purpose::Call || self.group_call.is_some() || !self.calls.is_empty() {
            return Ok(Vec::new());
        }
        let Some(held) = self.epoch(group, epoch)? else {
            return Ok(Vec::new());
        };
        let voice = GroupVoice {
            row: group,
            member: true,
            instant_voice: false,
            channel: false,
        };
        let record = ChatMessage::GroupCall {
            id: invite.reference,
            group_id: held.roster.group_id,
        };
        // The media logic rings, and gives up after 45 s unanswered.
        let effects = self.media.receive_group(ROOM, record, Some(voice));
        self.group_call = Some(GroupCallRoom {
            room: invite.room,
            token: invite.token.clone(),
            size: invite.size,
            group,
            group_id: held.roster.group_id,
            stream: invite.reference,
            key: group::call_key(&held.key, &held.roster.group_id, epoch, &invite.reference)?,
            members: held
                .roster
                .members()
                .iter()
                .map(|m| (m.identity, m.name.clone()))
                .collect(),
            wants_join: false,
            joined: false,
            origin: random::array()?,
            counter: 0,
            pending: Vec::new(),
            senders: Vec::new(),
            camera: VideoState::Off,
            lost_at: None,
        });
        self.group_call_video = video;
        let mut step = self.apply(effects);
        Ok(std::mem::take(&mut step.events))
    }

    /// Answers the group call ringing here: its room is listed in [`Device::relays`] to join.
    pub(crate) fn answer_group_call(&mut self, id: StreamId) -> Option<CallStep> {
        let call = self.group_call.as_mut().filter(|c| c.stream == id && !c.wants_join)?;
        call.wants_join = true;
        Some(CallStep {
            events: vec![Event::RelayWanted],
            ..CallStep::default()
        })
    }

    /// Whether the group call ringing here was offered as a video call.
    pub fn group_call_is_video(&self) -> bool {
        self.group_call.is_some() && self.group_call_video
    }

    pub(crate) fn group_call_job(&self) -> Result<Option<RelayJob>, DeviceError> {
        let Some(call) = self.group_call.as_ref().filter(|c| c.wants_join && !c.joined) else {
            return Ok(None);
        };
        let join = Join::new(call.room, call.token.clone(), call.size, 1)?;
        Ok(Some(RelayJob {
            room: call.room,
            join: join.encode(),
        }))
    }

    pub(crate) fn is_group_call_room(&self, room: &RoomId) -> bool {
        self.group_call.as_ref().is_some_and(|c| c.room == *room)
    }

    /// In the room: a new origin for this time in it, and the call joined.
    pub(crate) fn group_call_ready(&mut self) -> Result<RelayStep, DeviceError> {
        let me = self.call_self()?;
        let Some(call) = self.group_call.as_mut() else {
            return Ok(done());
        };
        call.joined = true;
        // A counter never restarts under an origin (§17.2): each join takes a new one.
        call.origin = random::array()?;
        call.counter = 0;
        let (id, camera) = (call.stream, call.camera);
        let back = call.lost_at.take().is_some();
        let mut step = RelayStep::default();
        let pending = std::mem::take(&mut call.pending);
        for record in &pending {
            step.send.push(call.seal(record)?);
        }
        if back {
            // In again after the connection dropped: the others are told, and answer with theirs.
            let effects = self.media.member_linked(ROOM);
            let out = self.apply(effects);
            step.send.extend(out.send.into_iter().map(|(_, frame)| frame));
            step.events.extend(out.events);
        } else if let Ok(mut effects) = self.media.join_group_call(id, &[ROOM], me) {
            // Answered here: the media logic joins now.
            if camera != VideoState::Off
                && let Ok(on) = self.media.set_group_camera(id, camera)
            {
                effects.send.extend(on.send);
                effects.actions.extend(on.actions);
            }
            let out = self.apply(effects);
            step.send.extend(out.send.into_iter().map(|(_, frame)| frame));
            step.events.extend(out.events);
        }
        Ok(step)
    }

    /// A frame of the room: a participant's record, for the media logic.
    pub(crate) fn group_call_frame(&mut self, frame: &[u8]) -> Result<RelayStep, DeviceError> {
        let Some(call) = self.group_call.as_mut() else {
            return Ok(done());
        };
        let mut step = RelayStep::default();
        let Ok((origin, _, record)) = group::open_call_frame(&call.key, frame) else {
            return Ok(step);
        };
        if origin == call.origin {
            return Ok(step);
        }
        let Ok(Some(message)) = ChatMessage::decode(&record) else {
            return Ok(step);
        };
        let voice = GroupVoice {
            row: call.group,
            member: true,
            instant_voice: false,
            channel: false,
        };
        let effects = match message {
            ChatMessage::GroupCall { group_id, .. } | ChatMessage::GroupTalkStart { group_id, .. }
                if group_id != call.group_id =>
            {
                return Ok(step);
            }
            message @ ChatMessage::GroupCall { .. } => self.media.receive_group(ROOM, message, Some(voice)),
            ChatMessage::GroupCallLeave { id } => {
                match call
                    .senders
                    .iter()
                    .find(|(o, _)| *o == origin)
                    .map(|&(_, number)| number)
                {
                    Some(number) => self.media.member_left(id, number),
                    None => return Ok(step),
                }
            }
            ChatMessage::CallPresence { member, .. } if call.number(&member).is_none() => return Ok(step),
            message @ ChatMessage::CallPresence { member, .. } => {
                let number = call.number(&member).expect("checked above");
                // A member's frames come under one origin at a time: the one of its latest join.
                if !call.senders.contains(&(origin, number)) {
                    call.senders.retain(|&(o, n)| o != origin && n != number);
                    call.senders.push((origin, number));
                }
                self.media.receive_call_presence(ROOM, number, message)
            }
            message @ ChatMessage::CallAudio { .. } => self.media.receive_call_audio(ROOM, message),
            message @ ChatMessage::CallVideo { .. } => self.media.receive_call_video(ROOM, message),
            message @ ChatMessage::CallKeyFrameRequest { .. } => {
                self.media.receive_call_key_frame_request(ROOM, message)
            }
            _ => return Ok(step),
        };
        let out = self.apply(effects);
        step.send.extend(out.send.into_iter().map(|(_, frame)| frame));
        step.done = !out.close.is_empty();
        step.events.extend(out.events);
        Ok(step)
    }

    /// The room's connection ended: the call goes on without it, which the media logic soon ends.
    /// The room's connection ended: the call joins the room again for a while (§17.2); the
    /// others, if any, soon miss this device and find it again once it is back.
    pub(crate) fn group_call_closed(&mut self) {
        let Some(call) = self.group_call.as_mut() else {
            return;
        };
        if call.joined {
            call.joined = false;
            call.lost_at.get_or_insert(now_ms());
            let effects = self.media.unlinked(ROOM);
            let step = self.apply(effects);
            self.call_events.extend(step.events);
        }
        if self
            .group_call
            .as_ref()
            .is_some_and(|c| c.wants_join && c.lost_at.is_some())
        {
            self.call_events.push(Event::RelayWanted);
        }
    }

    /// A group call away from its room too long ends as lost.
    pub(crate) fn group_call_reconnect_tick(&mut self, now: i64) -> Vec<Event> {
        let Some(id) = self
            .group_call
            .as_ref()
            .filter(|c| !c.joined && c.lost_at.is_some_and(|at| now - at >= RECONNECT_MS))
            .map(|c| c.stream)
        else {
            return Vec::new();
        };
        let effects = self.media.leave_group_call(id, EndReason::Lost).unwrap_or_default();
        self.apply(effects).events
    }

    /// Seals a record of the media logic for the room, holding it until the room is ready.
    pub(crate) fn seal_for_room(&mut self, record: ChatMessage) -> Option<(RoomId, Vec<u8>)> {
        let call = self.group_call.as_mut()?;
        if !call.joined {
            // Away from the room: what is said meanwhile is not heard later.
            let media = matches!(record, ChatMessage::CallAudio { .. } | ChatMessage::CallVideo { .. });
            if !(call.lost_at.is_some() && media) {
                call.pending.push(record);
            }
            return None;
        }
        let frame = call.seal(&record).ok()?;
        Some((call.room, frame))
    }

    /// This device in a group call: its call origin, and its identity key.
    fn call_self(&self) -> Result<CallSelf, DeviceError> {
        Ok(CallSelf {
            origin: random::array()?,
            identity: self.own()?.session.identity.public(),
        })
    }
}

fn done() -> RelayStep {
    RelayStep {
        done: true,
        ..RelayStep::default()
    }
}

#[cfg(test)]
mod tests {
    use airchat_media::Event as MediaEvent;
    use airchat_protocol::chat::VideoState;

    use super::*;
    use crate::{
        call_log::CallKind,
        groups::tests::{group_of_three, settle},
        testing::Server,
    };

    /// A relay room of a group call: who is in it, and frames on their way, by sender.
    struct Room {
        id: RoomId,
        joined: Vec<usize>,
        queue: Vec<(usize, Vec<u8>)>,
        events: Vec<Vec<Event>>,
    }

    impl Room {
        fn new(id: RoomId, devices: usize) -> Self {
            Self {
                id,
                joined: Vec::new(),
                queue: Vec::new(),
                events: vec![Vec::new(); devices],
            }
        }

        fn join(&mut self, devices: &mut [&mut Device], who: usize) {
            let step = devices[who].relay_ready(&self.id).unwrap();
            self.joined.push(who);
            self.events[who].extend(step.events);
            self.queue.extend(step.send.into_iter().map(|frame| (who, frame)));
            self.pump(devices);
        }

        /// What a call step of `who` sends, into the room.
        fn sent(&mut self, devices: &mut [&mut Device], who: usize, step: CallStep) {
            self.events[who].extend(step.events);
            self.queue.extend(step.send.into_iter().map(|(_, frame)| (who, frame)));
            self.pump(devices);
        }

        /// The relay passes every frame to everyone else in the room, until nobody sends more.
        fn pump(&mut self, devices: &mut [&mut Device]) {
            while !self.queue.is_empty() {
                for (from, frame) in std::mem::take(&mut self.queue) {
                    for &to in self.joined.iter().filter(|&&to| to != from) {
                        let step = devices[to].relay_frame(&self.id, &frame).unwrap();
                        self.events[to].extend(step.events);
                        self.queue.extend(step.send.into_iter().map(|frame| (to, frame)));
                    }
                }
            }
        }
    }

    fn heard(events: &[Event]) -> usize {
        events
            .iter()
            .filter(|e| matches!(e, Event::Call(MediaEvent::Audio { .. })))
            .count()
    }

    #[test]
    fn a_group_call_in_one_room_reaches_everyone_and_ends_when_they_leave() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, g_b, g_c], _) = group_of_three(&server);
        let id = ayla.start_group_call(&server, g_a, false).unwrap();
        assert!(matches!(
            ayla.start_group_call(&server, g_a, false),
            Err(DeviceError::Busy)
        ));
        let events = settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        assert!(events[1].contains(&Event::GroupCallRinging {
            group: g_b,
            call: id,
            video: false
        }));
        assert!(events[2].contains(&Event::GroupCallRinging {
            group: g_c,
            call: id,
            video: false
        }));
        let room_id = ayla.relays().unwrap()[0].room;
        assert!(berk.relays().unwrap().is_empty(), "rings, not yet in the room");
        let devices: &mut [&mut Device] = &mut [&mut ayla, &mut berk, &mut cem];
        let mut room = Room::new(room_id, 3);
        room.join(devices, 0);
        for who in [1, 2] {
            let step = devices[who].answer_call(id).unwrap();
            room.sent(devices, who, step);
            assert_eq!(devices[who].relays().unwrap()[0].room, room_id);
            if who == 2 {
                // Cem's camera goes on as it answers: the others hear of it once Cem is in.
                let step = devices[2].set_camera(id, VideoState::On).unwrap();
                assert!(step.send.is_empty());
            }
            room.join(devices, who);
        }
        // Everyone hears of everyone else.
        let numbered = |events: &[Event]| -> Vec<(ContactId, String)> {
            events
                .iter()
                .rev()
                .find_map(|e| match e {
                    Event::GroupCallChanged { members, .. } => Some(members.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        let members = |events: &[Event]| -> Vec<String> { numbered(events).into_iter().map(|(_, a)| a).collect() };
        let mut seen_by_ayla = members(&room.events[0]);
        seen_by_ayla.sort();
        assert_eq!(seen_by_ayla, ["berk@chat.example.org", "cem@chat.example.org"]);
        // Presences go on: half a minute later everyone still has everyone.
        let start = crate::device::now_ms();
        for second in 1..=30 {
            for who in 0..3 {
                let step = devices[who].call_tick_at(start + second * 1000);
                room.sent(devices, who, step);
            }
        }
        for who in 0..3 {
            assert_eq!(members(&room.events[who]).len(), 2, "device {who} still has both");
        }
        // Ayla's audio reaches both, once each.
        for _ in 0..3 {
            let step = devices[0].call_audio(id, &[0x5a; 80]);
            room.sent(devices, 0, step);
        }
        assert_eq!(heard(&room.events[1]), 3);
        assert_eq!(heard(&room.events[2]), 3);
        // Berk's camera: the others hear of it, and get its frames, under Berk's number.
        let berk_number = numbered(&room.events[2])
            .into_iter()
            .find(|(_, address)| address == "berk@chat.example.org")
            .map(|(number, _)| number)
            .unwrap();
        let cem_number = numbered(&room.events[1])
            .into_iter()
            .find(|(_, address)| address == "cem@chat.example.org")
            .map(|(number, _)| number)
            .unwrap();
        assert!(room.events[0].iter().any(|e| matches!(
            e,
            Event::Call(MediaEvent::VideoStateChanged { from, state: VideoState::On, .. }) if *from == cem_number
        )));
        let step = devices[1].set_camera(id, VideoState::On).unwrap();
        room.sent(devices, 1, step);
        for who in [0, 2] {
            assert!(room.events[who].iter().any(|e| matches!(
                e,
                Event::Call(MediaEvent::VideoStateChanged { from, state: VideoState::On, .. }) if *from == berk_number
            )));
        }
        let frame = vec![0x17; 3000];
        let step = devices[1].call_video(id, true, 0, (640, 480), &frame).unwrap();
        room.sent(devices, 1, step);
        for who in [0, 2] {
            assert!(room.events[who].iter().any(|e| matches!(
                e,
                Event::Call(MediaEvent::Video { from, key: true, frame: got, .. }) if *from == berk_number && **got == frame
            )));
        }
        // Cem cannot decode it any more: Berk is asked for a key frame.
        let step = devices[2].request_key_frame(id, berk_number).unwrap();
        room.sent(devices, 2, step);
        assert!(
            room.events[1]
                .iter()
                .any(|e| matches!(e, Event::Call(MediaEvent::KeyFrameRequested { id: asked }) if *asked == id))
        );
        // Cem leaves; the others go on, then Berk leaves and Ayla's call is over.
        let step = devices[2].hang_up(id);
        assert_eq!(step.close, [room_id]);
        room.sent(devices, 2, step);
        room.joined.retain(|&who| who != 2);
        assert_eq!(members(&room.events[0]), ["berk@chat.example.org"]);
        let step = devices[1].hang_up(id);
        room.sent(devices, 1, step);
        assert!(
            room.events[0]
                .iter()
                .any(|e| matches!(e, Event::Call(MediaEvent::CallEnded { id: ended, .. }) if *ended == id))
        );
        assert!(devices[0].group_call.is_none());
        // A group call in everyone's log: Ayla's out, the others' in.
        let logged: Vec<_> = devices.iter().map(|d| d.call_log().unwrap()[0].clone()).collect();
        assert_eq!((logged[0].kind, logged[0].group), (CallKind::Outgoing, Some(g_a)));
        assert_eq!((logged[1].kind, logged[1].group), (CallKind::Incoming, Some(g_b)));
        assert_eq!((logged[2].kind, logged[2].contact), (CallKind::Incoming, None));
    }

    #[test]
    fn each_join_of_the_room_takes_a_new_origin() {
        let server = Server::new();
        let ([(_a, mut ayla), _, _], [g_a, _, _], _) = group_of_three(&server);
        ayla.start_group_call(&server, g_a, false).unwrap();
        ayla.group_call_ready().unwrap();
        let first = ayla.group_call.as_ref().unwrap().origin;
        // Its connection drops; joining again must not count again from 0 under that origin.
        ayla.group_call_closed();
        assert_eq!(ayla.relays().unwrap().len(), 1, "joins again");
        ayla.group_call_ready().unwrap();
        let call = ayla.group_call.as_ref().unwrap();
        assert_ne!(call.origin, first);
        assert!(call.counter <= 1);
    }

    #[test]
    fn a_member_whose_room_drops_joins_it_again_or_its_call_ends_as_lost() {
        let server = Server::new();
        let ([(_a, mut ayla), (_b, mut berk), (_c, mut cem)], [g_a, ..], _) = group_of_three(&server);
        let id = ayla.start_group_call(&server, g_a, false).unwrap();
        settle(&server, &mut [&mut ayla, &mut berk, &mut cem]);
        let room_id = ayla.relays().unwrap()[0].room;
        let devices: &mut [&mut Device] = &mut [&mut ayla, &mut berk, &mut cem];
        let mut room = Room::new(room_id, 3);
        room.join(devices, 0);
        for who in [1, 2] {
            let step = devices[who].answer_call(id).unwrap();
            room.sent(devices, who, step);
            room.join(devices, who);
        }
        // Cem's connection drops; it joins the room again and is heard again.
        devices[2].relay_closed(&room_id);
        room.joined.retain(|&who| who != 2);
        assert!(devices[2].call_tick().events.contains(&Event::RelayWanted));
        assert!(devices[2].call_audio(id, &[1; 80]).send.is_empty(), "not heard later");
        assert_eq!(devices[2].relays().unwrap()[0].room, room_id);
        room.join(devices, 2);
        let before = heard(&room.events[0]);
        let step = devices[2].call_audio(id, &[0x5a; 80]);
        room.sent(devices, 2, step);
        assert_eq!(heard(&room.events[0]), before + 1);
        // Cem's drops again and stays away: a minute later its call ends as lost.
        devices[2].relay_closed(&room_id);
        room.joined.retain(|&who| who != 2);
        let step = devices[2].call_tick_at(crate::device::now_ms() + 61_000);
        assert!(step.events.iter().any(|e| matches!(
            e,
            Event::Call(MediaEvent::CallEnded {
                reason: EndReason::Lost,
                ..
            })
        )));
        assert!(devices[2].relays().unwrap().is_empty());
    }
}
