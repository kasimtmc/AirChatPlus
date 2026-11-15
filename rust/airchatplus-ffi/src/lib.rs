//! UniFFI interface of the AirChat+ core.
//!
//! Keep this layer thin: type conversions only, no protocol logic. Secrets that cross the boundary
//! (the PIN, the password) are wiped on the Rust side once used; the platform must wipe its own
//! copies. Calls that reach the server block: make them off the main thread.

use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

use airchat_media::{Event as MediaEvent, jitter};
use airchat_protocol::{
    chat::{EndReason, StreamId, VideoState},
    crypto::pin::PinParams,
    group::GroupError,
};
use airchat_storage::VaultError;
use airchatplus_core::{
    account::{self, ClientError, Unreachable},
    call_log,
    device::{self, Device, DeviceError},
    groups,
    mailbox::{self, Event},
    talks,
};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// Carries requests to the server; the platform implements it.
#[uniffi::export(foreign)]
pub trait Transport: Send + Sync {
    /// POSTs `request` to the server's account endpoint and returns the body of the answer.
    fn post(&self, request: Vec<u8>) -> Result<Vec<u8>, NetworkError>;
    /// POSTs `request` to the server's files endpoint (up to 64 MiB either way).
    fn post_files(&self, request: Vec<u8>) -> Result<Vec<u8>, NetworkError>;
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NetworkError {
    #[error("the server could not be reached")]
    Unreachable,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for NetworkError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unreachable
    }
}

struct Carrier(Arc<dyn Transport>);

impl account::Transport for Carrier {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.0.post(request.to_vec()).map_err(|_| Unreachable)
    }

    fn files(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.0.post_files(request.to_vec()).map_err(|_| Unreachable)
    }
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    #[error("this device already has its storage")]
    AlreadyExists,
    #[error("this device has no storage yet")]
    NoStorage,
    #[error("the PIN is too short")]
    PinTooShort,
    #[error("wrong PIN")]
    WrongPin,
    #[error("the PIN record is corrupted")]
    CorruptRecord,
    #[error("already signed in")]
    SignedIn,
    #[error("not signed in")]
    NotSignedIn,
    #[error("not a valid address")]
    InvalidAddress,
    #[error("contacts on other servers are not supported yet")]
    OtherServer,
    #[error("already a contact")]
    AlreadyContact,
    #[error("no such account, contact or request")]
    NoSuch,
    #[error("a message must have 1 to 8192 bytes")]
    InvalidMessage,
    #[error("the contact is blocked")]
    Blocked,
    #[error("only an admin of the group may")]
    NotAdmin,
    #[error("a call is on already")]
    Busy,
    #[error("a group has 2 to 32 members")]
    GroupSize,
    #[error("not a valid name")]
    InvalidName,
    #[error("not a valid server name")]
    InvalidServer,
    #[error("the password is too short")]
    PasswordTooShort,
    #[error("the name is taken")]
    NameTaken,
    #[error("wrong name or password")]
    WrongCredentials,
    #[error("too many attempts")]
    TooManyAttempts { retry_after_seconds: u32 },
    #[error("the session is no longer valid")]
    SessionRefused,
    #[error("the server refused")]
    Refused,
    #[error("the server could not be reached")]
    Unreachable,
    #[error("the server and this device do not understand each other")]
    Protocol,
    #[error("storage failed")]
    Storage,
}

impl From<ClientError> for CoreError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::InvalidName => Self::InvalidName,
            ClientError::InvalidServer => Self::InvalidServer,
            ClientError::PasswordTooShort => Self::PasswordTooShort,
            ClientError::NameTaken => Self::NameTaken,
            ClientError::WrongCredentials => Self::WrongCredentials,
            ClientError::TooManyAttempts { retry_after } => Self::TooManyAttempts {
                retry_after_seconds: retry_after,
            },
            ClientError::SessionRefused => Self::SessionRefused,
            ClientError::Refused => Self::Refused,
            ClientError::Unreachable => Self::Unreachable,
            ClientError::Protocol => Self::Protocol,
            ClientError::Crypto(_) => Self::Storage,
        }
    }
}

impl From<DeviceError> for CoreError {
    fn from(error: DeviceError) -> Self {
        match error {
            DeviceError::AlreadyExists => Self::AlreadyExists,
            DeviceError::NotFound => Self::NoStorage,
            DeviceError::PinTooShort => Self::PinTooShort,
            DeviceError::SignedIn => Self::SignedIn,
            DeviceError::NotSignedIn => Self::NotSignedIn,
            DeviceError::InvalidAddress => Self::InvalidAddress,
            DeviceError::OtherServer => Self::OtherServer,
            DeviceError::AlreadyContact => Self::AlreadyContact,
            DeviceError::NoSuch => Self::NoSuch,
            DeviceError::InvalidMessage => Self::InvalidMessage,
            DeviceError::Blocked => Self::Blocked,
            DeviceError::NotAdmin => Self::NotAdmin,
            DeviceError::Busy => Self::Busy,
            DeviceError::Group(GroupError::InvalidMembers) => Self::GroupSize,
            DeviceError::Group(GroupError::InvalidName) => Self::InvalidName,
            DeviceError::Group(_) => Self::Protocol,
            DeviceError::Vault(VaultError::WrongCredential) => Self::WrongPin,
            DeviceError::Vault(_) => Self::CorruptRecord,
            DeviceError::Storage(_) => Self::Storage,
            DeviceError::Client(error) => error.into(),
        }
    }
}

/// Something the user should see.
#[derive(uniffi::Enum)]
pub enum CoreEvent {
    RequestReceived {
        request: i64,
        address: String,
    },
    ContactAdded {
        contact: i64,
        address: String,
    },
    MessageReceived {
        contact: i64,
        message: i64,
    },
    MessageDelivered {
        contact: i64,
        message: i64,
    },
    /// A file's content arrived whole.
    FileReceived {
        contact: i64,
        message: i64,
    },
    /// A relay room waits: open the rooms of `relays()`.
    RelayWanted,
    /// A file waits at the server: run `transfer_files()`.
    FilesWaiting,
    GroupJoined {
        group: i64,
    },
    /// A group's members or name changed.
    GroupChanged {
        group: i64,
    },
    /// Removed from a group, or it ended.
    GroupLeft {
        group: i64,
    },
    /// An admin deleted a group for everyone.
    GroupDeleted {
        group: i64,
    },
    /// A group file's content arrived whole.
    GroupFileReceived {
        group: i64,
        message: i64,
    },
    GroupMessageReceived {
        group: i64,
        message: i64,
    },
    /// Another member has one of our group messages.
    GroupMessageDelivered {
        group: i64,
        message: i64,
    },
    /// A contact calls: ring.
    CallRinging {
        call: Vec<u8>,
        contact: i64,
        video: bool,
    },
    /// Our call rings at the contact's.
    CallReached {
        call: Vec<u8>,
    },
    CallAccepted {
        call: Vec<u8>,
    },
    CallEnded {
        call: Vec<u8>,
        reason: CallEndReason,
    },
    /// A 20 ms Opus packet of `from` (the contact, or a group call's participant): into its
    /// jitter buffer.
    CallAudio {
        call: Vec<u8>,
        from: i64,
        seq: u32,
        packet: Vec<u8>,
    },
    /// The camera of `from` (the contact, or a group call's participant) went on, off or paused.
    CallCamera {
        call: Vec<u8>,
        from: i64,
        state: Camera,
    },
    /// A whole frame of the video of `from`: H.264, Annex B.
    CallVideo {
        call: Vec<u8>,
        from: i64,
        key: bool,
        rotation: u8,
        width: u16,
        height: u16,
        frame: Vec<u8>,
    },
    /// The contact cannot decode our video: make the next frame a key frame.
    KeyFrameWanted {
        call: Vec<u8>,
    },
    /// A contact called while this device could not ring.
    CallMissed {
        contact: i64,
    },
    /// The contact talks to us, and we listen: play its audio until the talk ends.
    TalkStarted {
        talk: Vec<u8>,
        contact: i64,
    },
    /// A talk ended: ours (turned down, *busy*, lost, or let go of), or the contact's.
    TalkEnded {
        talk: Vec<u8>,
        reason: CallEndReason,
    },
    /// Our talk is heard live: the contact's device joined its room.
    TalkLive {
        talk: Vec<u8>,
    },
    /// A member calls the group: ring.
    GroupCallRinging {
        group: i64,
        call: Vec<u8>,
        video: bool,
    },
    /// Who else is in the group call now.
    GroupCallChanged {
        call: Vec<u8>,
        members: Vec<CallMember>,
    },
    /// Signed in elsewhere or out: sign out here.
    SessionEnded,
}

/// A participant of a group call: its number in the call (the `from` of its audio and video), and
/// its address.
#[derive(uniffi::Record)]
pub struct CallMember {
    pub member: i64,
    pub address: String,
}

#[derive(uniffi::Enum, Clone, Copy)]
pub enum CallEndReason {
    HungUp,
    Declined,
    Busy,
    NotAllowed,
    NoAnswer,
    Lost,
    Interrupted,
}

#[derive(uniffi::Enum, Clone, Copy)]
pub enum Camera {
    Off,
    On,
    Paused,
}

/// The core's events the platform handles; push-to-talk is not here yet.
fn events(list: Vec<Event>) -> Vec<CoreEvent> {
    list.into_iter().filter_map(CoreEvent::convert).collect()
}

impl CoreEvent {
    fn convert(event: Event) -> Option<Self> {
        Some(match event {
            Event::Call(event) => return Self::call(event),
            Event::CallMissed { contact } => Self::CallMissed { contact },
            Event::TalkLive { talk } => Self::TalkLive { talk: talk.to_vec() },
            Event::GroupCallRinging { group, call, video } => Self::GroupCallRinging {
                group,
                call: call.to_vec(),
                video,
            },
            Event::GroupCallChanged { call, members } => Self::GroupCallChanged {
                call: call.to_vec(),
                members: members
                    .into_iter()
                    .map(|(member, address)| CallMember { member, address })
                    .collect(),
            },
            Event::RequestReceived { request, address } => Self::RequestReceived { request, address },
            Event::ContactAdded { contact, address } => Self::ContactAdded { contact, address },
            Event::MessageReceived { contact, message } => Self::MessageReceived { contact, message },
            Event::MessageDelivered { contact, message } => Self::MessageDelivered { contact, message },
            Event::FileReceived { contact, message } => Self::FileReceived { contact, message },
            Event::RelayWanted => Self::RelayWanted,
            Event::FilesWaiting => Self::FilesWaiting,
            Event::GroupJoined { group } => Self::GroupJoined { group },
            Event::GroupChanged { group } => Self::GroupChanged { group },
            Event::GroupLeft { group } => Self::GroupLeft { group },
            Event::GroupDeleted { group } => Self::GroupDeleted { group },
            Event::GroupFileReceived { group, message } => Self::GroupFileReceived { group, message },
            Event::GroupMessageReceived { group, message } => Self::GroupMessageReceived { group, message },
            Event::GroupMessageDelivered { group, message } => Self::GroupMessageDelivered { group, message },
            Event::SessionEnded => Self::SessionEnded,
        })
    }

    fn call(event: MediaEvent) -> Option<Self> {
        Some(match event {
            MediaEvent::CallRinging { id, contact, video } => Self::CallRinging {
                call: id.to_vec(),
                contact,
                video,
            },
            MediaEvent::CallReached { id } => Self::CallReached { call: id.to_vec() },
            MediaEvent::CallAccepted { id } => Self::CallAccepted { call: id.to_vec() },
            MediaEvent::CallEnded { id, reason } => Self::CallEnded {
                call: id.to_vec(),
                reason: end_reason(reason),
            },
            MediaEvent::TalkStarted { id, contact } => Self::TalkStarted {
                talk: id.to_vec(),
                contact,
            },
            MediaEvent::TalkEnded { id, reason } => Self::TalkEnded {
                talk: id.to_vec(),
                reason: end_reason(reason),
            },
            MediaEvent::Audio {
                stream,
                from,
                seq,
                packet,
            } => Self::CallAudio {
                call: stream.to_vec(),
                from,
                seq,
                packet: packet.to_vec(),
            },
            MediaEvent::VideoStateChanged { id, from, state } => Self::CallCamera {
                call: id.to_vec(),
                from,
                state: match state {
                    VideoState::On => Camera::On,
                    VideoState::Paused => Camera::Paused,
                    _ => Camera::Off,
                },
            },
            MediaEvent::Video {
                stream,
                key,
                rotation,
                width,
                height,
                frame,
                from,
            } => Self::CallVideo {
                call: stream.to_vec(),
                from,
                key,
                rotation,
                width,
                height,
                frame: frame.to_vec(),
            },
            MediaEvent::KeyFrameRequested { id } => Self::KeyFrameWanted { call: id.to_vec() },
            _ => return None,
        })
    }
}

fn end_reason(reason: EndReason) -> CallEndReason {
    match reason {
        EndReason::HungUp => CallEndReason::HungUp,
        EndReason::Declined => CallEndReason::Declined,
        EndReason::Busy => CallEndReason::Busy,
        EndReason::NotAllowed => CallEndReason::NotAllowed,
        EndReason::NoAnswer => CallEndReason::NoAnswer,
        EndReason::Lost => CallEndReason::Lost,
        EndReason::Interrupted => CallEndReason::Interrupted,
    }
}

/// When this device's user takes push-to-talk (§17.3).
#[derive(uniffi::Record)]
pub struct TalkSettings {
    /// Off until then (milliseconds since the epoch); 0 if not turned off, `i64::MAX` for good.
    pub off_until: i64,
    /// On only between these minutes of the local day; both or neither.
    pub from_minute: Option<u16>,
    pub to_minute: Option<u16>,
}

/// A frame for a relay room.
#[derive(uniffi::Record)]
pub struct RoomFrame {
    pub room: Vec<u8>,
    pub frame: Vec<u8>,
}

/// What a call wants done: frames to send in rooms, rooms to leave, and events.
#[derive(uniffi::Record)]
pub struct CallStep {
    pub send: Vec<RoomFrame>,
    pub close: Vec<Vec<u8>>,
    pub events: Vec<CoreEvent>,
}

impl From<airchatplus_core::calls::CallStep> for CallStep {
    fn from(step: airchatplus_core::calls::CallStep) -> Self {
        Self {
            send: step
                .send
                .into_iter()
                .map(|(room, frame)| RoomFrame {
                    room: room.to_vec(),
                    frame,
                })
                .collect(),
            close: step.close.into_iter().map(|room| room.to_vec()).collect(),
            events: events(step.events),
        }
    }
}

fn stream(bytes: &[u8]) -> Result<StreamId, CoreError> {
    bytes.try_into().map_err(|_| CoreError::NoSuch)
}

/// Puts a call's incoming audio back in order and paces it.
#[derive(uniffi::Object)]
pub struct JitterBuffer(Mutex<jitter::JitterBuffer>);

#[derive(uniffi::Enum)]
pub enum Playout {
    /// Decode and play this packet.
    Packet { data: Vec<u8> },
    /// A packet is lost or late: conceal the gap.
    Missing,
    /// Nothing to play: play silence.
    Silence,
}

#[uniffi::export]
impl JitterBuffer {
    /// Holds `target` packets before playing; beyond `max`, drops the oldest.
    #[uniffi::constructor]
    pub fn new(target: u32, max: u32) -> Arc<Self> {
        Arc::new(Self(Mutex::new(jitter::JitterBuffer::new(
            target as usize,
            max as usize,
        ))))
    }

    pub fn push(&self, seq: u32, packet: Vec<u8>) {
        if let Ok(mut buffer) = self.0.lock() {
            buffer.push(seq, Zeroizing::new(packet));
        }
    }

    /// What to play for the next 20 ms frame.
    pub fn pop(&self) -> Playout {
        match self.0.lock().map(|mut buffer| buffer.pop()) {
            Ok(jitter::Playout::Packet(packet)) => Playout::Packet { data: packet.to_vec() },
            Ok(jitter::Playout::Missing) => Playout::Missing,
            _ => Playout::Silence,
        }
    }
}

/// What a mailbox frame leads to: a frame to send back, events, and whether to close.
#[derive(uniffi::Record)]
pub struct FrameResult {
    pub reply: Option<Vec<u8>>,
    pub events: Vec<CoreEvent>,
    pub close: bool,
}

#[derive(uniffi::Enum, Clone, Copy)]
pub enum CallKind {
    Outgoing,
    Incoming,
    Missed,
}

/// A call in the log: with a contact, or a group.
#[derive(uniffi::Record)]
pub struct CallLogRecord {
    pub id: i64,
    pub contact: Option<i64>,
    pub group: Option<i64>,
    pub kind: CallKind,
    pub video: bool,
    pub started_at: i64,
    /// From the answer to the end; 0 if nobody answered.
    pub duration_ms: i64,
}

#[derive(uniffi::Record)]
pub struct ContactRecord {
    pub id: i64,
    pub address: String,
    pub added_at: i64,
    pub blocked: bool,
}

#[derive(uniffi::Record)]
pub struct RequestRecord {
    pub id: i64,
    pub address: String,
    pub received_at: i64,
}

#[derive(uniffi::Record)]
pub struct MessageRecord {
    pub id: i64,
    pub contact: i64,
    pub outgoing: bool,
    pub text: String,
    pub sent_at: i64,
    pub stored_at: i64,
    pub delivered: bool,
    pub file: Option<FileRecord>,
    /// A file not across within its three hours.
    pub failed: bool,
    /// A talk's voice message whose content went, 15 minutes after it was first played.
    pub expired: bool,
}

#[derive(uniffi::Record)]
pub struct FileRecord {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub stored: u64,
}

#[derive(uniffi::Record)]
pub struct GroupRecord {
    pub id: i64,
    pub name: String,
    pub members: Vec<GroupMemberRecord>,
    /// Left, removed or ended: only the history stays.
    pub gone: bool,
}

#[derive(uniffi::Record)]
pub struct GroupMemberRecord {
    pub address: String,
    pub admin: bool,
    pub me: bool,
}

#[derive(uniffi::Record)]
pub struct GroupMessageRecord {
    pub id: i64,
    pub sender: String,
    pub outgoing: bool,
    /// The sender left the group; `text` is empty.
    pub left: bool,
    pub text: String,
    pub sent_at: i64,
    pub stored_at: i64,
    /// For ours: the members that have it.
    pub received_by: Vec<String>,
    pub file: Option<FileRecord>,
    /// A file not delivered, or no longer to be had, within the 7 days.
    pub failed: bool,
}

/// A relay room to open or join: connect to the relay endpoint and send `join`.
#[derive(uniffi::Record)]
pub struct RelayJob {
    pub room: Vec<u8>,
    pub join: Vec<u8>,
}

/// What a relay frame leads to: frames to send back, events, and whether the room is done.
#[derive(uniffi::Record)]
pub struct RelayStep {
    pub send: Vec<Vec<u8>>,
    pub done: bool,
    pub events: Vec<CoreEvent>,
}

impl From<airchatplus_core::transfer::RelayStep> for RelayStep {
    fn from(step: airchatplus_core::transfer::RelayStep) -> Self {
        Self {
            send: step.send,
            done: step.done,
            events: events(step.events),
        }
    }
}

fn room(bytes: &[u8]) -> Result<airchat_protocol::relay::RoomId, CoreError> {
    bytes.try_into().map_err(|_| CoreError::NoSuch)
}

/// The device's storage, open; everything goes through it.
#[derive(uniffi::Object)]
pub struct CoreDevice(Mutex<Device>);

#[derive(uniffi::Record)]
pub struct NewDevice {
    pub device: Arc<CoreDevice>,
    /// To be kept by the platform, wrapped by its secure hardware.
    pub pin_record: Vec<u8>,
}

/// The type of a talk's voice message (protocol §17.3).
#[uniffi::export]
pub fn talk_voice_mime() -> String {
    talks::TALK_VOICE_MIME.into()
}

#[uniffi::export]
pub fn min_pin_length() -> u32 {
    device::MIN_PIN_LEN as u32
}

#[uniffi::export]
pub fn min_password_chars() -> u32 {
    account::MIN_PASSWORD_CHARS as u32
}

/// The name as the server knows it (trimmed, lowercased), or `InvalidName`.
#[uniffi::export]
pub fn normalize_name(typed: String) -> Result<String, CoreError> {
    Ok(account::normalize_name(&typed)?)
}

#[uniffi::export]
pub fn device_exists(dir: String) -> bool {
    Device::exists(Path::new(&dir))
}

/// Makes this device's encrypted storage in `dir`, locked by `pin`. Slow (key derivation).
#[uniffi::export]
pub fn create_device(dir: String, pin: String) -> Result<NewDevice, CoreError> {
    let pin = Zeroizing::new(pin);
    let (device, pin_record) = Device::create(Path::new(&dir), pin.as_bytes(), PinParams::DEFAULT)?;
    Ok(NewDevice {
        device: Arc::new(CoreDevice(Mutex::new(device))),
        pin_record,
    })
}

/// Opens this device's storage with the PIN. Slow (key derivation).
#[uniffi::export]
pub fn unlock_device(dir: String, pin_record: Vec<u8>, pin: String) -> Result<Arc<CoreDevice>, CoreError> {
    let pin = Zeroizing::new(pin);
    let device = Device::unlock(Path::new(&dir), &pin_record, pin.as_bytes())?;
    Ok(Arc::new(CoreDevice(Mutex::new(device))))
}

#[uniffi::export]
impl CoreDevice {
    /// `name@server` while signed in.
    pub fn address(&self) -> Option<String> {
        self.lock().address()
    }

    /// Creates the account and signs in. Slow and blocking.
    pub fn register(
        &self,
        transport: Arc<dyn Transport>,
        server: String,
        name: String,
        password: String,
    ) -> Result<(), CoreError> {
        let password = Zeroizing::new(password);
        Ok(self.lock().register(&Carrier(transport), &server, &name, &password)?)
    }

    /// Signs in with a new identity; true if another device was signed out. Slow and blocking.
    pub fn sign_in(
        &self,
        transport: Arc<dyn Transport>,
        server: String,
        name: String,
        password: String,
    ) -> Result<bool, CoreError> {
        let password = Zeroizing::new(password);
        Ok(self.lock().sign_in(&Carrier(transport), &server, &name, &password)?)
    }

    /// Forgets the account here (contacts and messages too) and ends its session.
    pub fn sign_out(&self, transport: Arc<dyn Transport>) -> Result<(), CoreError> {
        Ok(self.lock().sign_out(&Carrier(transport))?)
    }

    /// Renews the static key when due, tells contacts, sends what waits: run whenever the mailbox
    /// connection opens, and every few hours while it stays open.
    pub fn maintain(&self, transport: Arc<dyn Transport>) -> Result<(), CoreError> {
        Ok(self.lock().maintain(&Carrier(transport))?)
    }

    /// Publishes keys not published yet; run when the server is reachable again.
    pub fn publish(&self, transport: Arc<dyn Transport>) -> Result<(), CoreError> {
        Ok(self.lock().publish(&Carrier(transport))?)
    }

    pub fn add_contact(&self, transport: Arc<dyn Transport>, address: String) -> Result<(), CoreError> {
        Ok(self.lock().add_contact(&Carrier(transport), &address)?)
    }

    /// One frame of the mailbox connection, as received.
    pub fn on_frame(&self, transport: Arc<dyn Transport>, frame: Vec<u8>) -> Result<FrameResult, CoreError> {
        let outcome = self.lock().on_frame(&Carrier(transport), &frame)?;
        Ok(FrameResult {
            reply: outcome.reply,
            events: events(outcome.events),
            close: outcome.close,
        })
    }

    pub fn accept_request(&self, transport: Arc<dyn Transport>, request: i64) -> Result<i64, CoreError> {
        Ok(self.lock().accept_request(&Carrier(transport), request)?)
    }

    pub fn decline_request(&self, request: i64) -> Result<(), CoreError> {
        Ok(self.lock().decline_request(request)?)
    }

    /// Blocks a contact: it can no longer leave mail, and what it sends is dropped.
    pub fn block(&self, transport: Arc<dyn Transport>, contact: i64) -> Result<(), CoreError> {
        Ok(self.lock().block(&Carrier(transport), contact)?)
    }

    pub fn unblock(&self, transport: Arc<dyn Transport>, contact: i64) -> Result<(), CoreError> {
        Ok(self.lock().unblock(&Carrier(transport), contact)?)
    }

    pub fn send_text(&self, transport: Arc<dyn Transport>, contact: i64, text: String) -> Result<i64, CoreError> {
        Ok(self.lock().send_text(&Carrier(transport), contact, &text)?)
    }

    /// Sends what waits: run when the server is reachable again.
    pub fn flush(&self, transport: Arc<dyn Transport>) -> Result<(), CoreError> {
        Ok(self.lock().flush(&Carrier(transport))?)
    }

    /// Sends a file (at most 64 MiB): offered in mail; its content waits at the server, sealed, until
    /// taken (at most 7 days). Then run `transfer_files()`.
    pub fn send_file(
        &self,
        transport: Arc<dyn Transport>,
        contact: i64,
        bytes: Vec<u8>,
        mime: String,
        name: String,
    ) -> Result<i64, CoreError> {
        let bytes = Zeroizing::new(bytes);
        Ok(self
            .lock()
            .send_file(&Carrier(transport), contact, &bytes, &mime, &name)?)
    }

    /// A file's content, once here whole.
    pub fn read_file(&self, message: i64) -> Result<Vec<u8>, CoreError> {
        Ok(self.lock().read_file(message)?.to_vec())
    }

    /// The relay rooms to be in now.
    pub fn relays(&self) -> Result<Vec<RelayJob>, CoreError> {
        Ok(self
            .lock()
            .relays()?
            .into_iter()
            .map(|job| RelayJob {
                room: job.room.to_vec(),
                join: job.join,
            })
            .collect())
    }

    /// The relay answered *ready* in `room`.
    pub fn relay_ready(&self, room: Vec<u8>) -> Result<RelayStep, CoreError> {
        Ok(self.lock().relay_ready(&self::room(&room)?)?.into())
    }

    /// A frame the relay passed on in `room`.
    pub fn relay_frame(&self, room: Vec<u8>, frame: Vec<u8>) -> Result<RelayStep, CoreError> {
        Ok(self.lock().relay_frame(&self::room(&room)?, &frame)?.into())
    }

    /// The connection to `room` ended.
    pub fn relay_closed(&self, room: Vec<u8>) {
        if let Ok(room) = self::room(&room) {
            self.lock().relay_closed(&room);
        }
    }

    /// Calls a contact; returns the call's id. Then open the rooms of `relays()`.
    pub fn start_call(&self, transport: Arc<dyn Transport>, contact: i64, video: bool) -> Result<Vec<u8>, CoreError> {
        Ok(self.lock().start_call(&Carrier(transport), contact, video)?.to_vec())
    }

    /// Talks to a contact (push-to-talk); returns the talk's id. Then `call_audio` with it for each
    /// packet, and `end_talk`.
    pub fn start_talk(&self, transport: Arc<dyn Transport>, contact: i64) -> Result<Vec<u8>, CoreError> {
        Ok(self.lock().start_talk(&Carrier(transport), contact)?.to_vec())
    }

    pub fn end_talk(&self, talk: Vec<u8>) -> Result<CallStep, CoreError> {
        Ok(self.lock().end_talk(stream(&talk)?).into())
    }

    /// The contact whose talks play now: the one whose conversation is on screen, while the user
    /// takes push-to-talk; none otherwise.
    pub fn set_talk_listener(&self, contact: Option<i64>) {
        self.lock().set_talk_listener(contact);
    }

    pub fn talk_settings(&self) -> Result<TalkSettings, CoreError> {
        let settings = self.lock().talk_settings()?;
        Ok(TalkSettings {
            off_until: settings.off_until,
            from_minute: settings.hours.map(|(from, _)| from),
            to_minute: settings.hours.map(|(_, to)| to),
        })
    }

    pub fn set_talk_settings(&self, settings: TalkSettings) -> Result<(), CoreError> {
        let hours = settings.from_minute.zip(settings.to_minute);
        Ok(self.lock().set_talk_settings(talks::TalkSettings {
            off_until: settings.off_until,
            hours,
        })?)
    }

    /// Calls a group; returns the call's id. Then open the rooms of `relays()`.
    pub fn start_group_call(
        &self,
        transport: Arc<dyn Transport>,
        group: i64,
        video: bool,
    ) -> Result<Vec<u8>, CoreError> {
        Ok(self
            .lock()
            .start_group_call(&Carrier(transport), group, video)?
            .to_vec())
    }

    pub fn answer_call(&self, call: Vec<u8>) -> Result<CallStep, CoreError> {
        Ok(self.lock().answer_call(stream(&call)?)?.into())
    }

    /// Hangs up, cancels or declines.
    pub fn hang_up(&self, call: Vec<u8>) -> Result<CallStep, CoreError> {
        Ok(self.lock().hang_up(stream(&call)?).into())
    }

    pub fn set_camera(&self, call: Vec<u8>, state: Camera) -> Result<CallStep, CoreError> {
        let state = match state {
            Camera::Off => VideoState::Off,
            Camera::On => VideoState::On,
            Camera::Paused => VideoState::Paused,
        };
        Ok(self.lock().set_camera(stream(&call)?, state)?.into())
    }

    /// A 20 ms Opus packet of the microphone.
    pub fn call_audio(&self, call: Vec<u8>, packet: Vec<u8>) -> Result<CallStep, CoreError> {
        Ok(self.lock().call_audio(stream(&call)?, &packet).into())
    }

    /// An encoded frame of the camera: H.264, Annex B.
    pub fn call_video(
        &self,
        call: Vec<u8>,
        key: bool,
        rotation: u8,
        width: u16,
        height: u16,
        frame: Vec<u8>,
    ) -> Result<CallStep, CoreError> {
        Ok(self
            .lock()
            .call_video(stream(&call)?, key, rotation, (width, height), &frame)?
            .into())
    }

    pub fn request_key_frame(&self, call: Vec<u8>, from: i64) -> Result<CallStep, CoreError> {
        Ok(self.lock().request_key_frame(stream(&call)?, from)?.into())
    }

    /// Every second while a call is on.
    pub fn call_tick(&self) -> CallStep {
        self.lock().call_tick().into()
    }

    /// Makes a group of us, its admin, and `contacts`.
    pub fn create_group(
        &self,
        transport: Arc<dyn Transport>,
        name: String,
        contacts: Vec<i64>,
    ) -> Result<i64, CoreError> {
        Ok(self.lock().create_group(&Carrier(transport), &name, &contacts)?)
    }

    pub fn add_to_group(&self, transport: Arc<dyn Transport>, group: i64, contact: i64) -> Result<(), CoreError> {
        Ok(self.lock().add_to_group(&Carrier(transport), group, contact)?)
    }

    pub fn remove_from_group(
        &self,
        transport: Arc<dyn Transport>,
        group: i64,
        address: String,
    ) -> Result<(), CoreError> {
        Ok(self.lock().remove_from_group(&Carrier(transport), group, &address)?)
    }

    /// Makes a member an admin, or no longer one.
    pub fn set_admin(
        &self,
        transport: Arc<dyn Transport>,
        group: i64,
        address: String,
        admin: bool,
    ) -> Result<(), CoreError> {
        Ok(self.lock().set_admin(&Carrier(transport), group, &address, admin)?)
    }

    /// Deletes a group for every member (an admin only).
    pub fn delete_group(&self, transport: Arc<dyn Transport>, group: i64) -> Result<(), CoreError> {
        Ok(self.lock().delete_group(&Carrier(transport), group)?)
    }

    pub fn leave_group(&self, transport: Arc<dyn Transport>, group: i64) -> Result<(), CoreError> {
        Ok(self.lock().leave_group(&Carrier(transport), group)?)
    }

    pub fn send_group_text(&self, transport: Arc<dyn Transport>, group: i64, text: String) -> Result<i64, CoreError> {
        Ok(self.lock().send_group_text(&Carrier(transport), group, &text)?)
    }

    /// Sends a file to a group (at most 64 MiB), uploaded once for every member. Then run
    /// `transfer_files()`.
    pub fn send_group_file(
        &self,
        transport: Arc<dyn Transport>,
        group: i64,
        bytes: Vec<u8>,
        mime: String,
        name: String,
    ) -> Result<i64, CoreError> {
        let bytes = Zeroizing::new(bytes);
        Ok(self
            .lock()
            .send_group_file(&Carrier(transport), group, &bytes, &mime, &name)?)
    }

    /// Carries every upload and download waiting (§18), the device free while bytes travel; returns
    /// what arrived. Run after sending a file, on `FilesWaiting`, and when the server is back.
    pub fn transfer_files(&self, transport: Arc<dyn Transport>) -> Result<Vec<CoreEvent>, CoreError> {
        let carrier = Carrier(transport);
        let mut arrived = Vec::new();
        loop {
            let job = self.lock().next_upload(&carrier)?;
            let Some(job) = job else { break };
            let answer = carrier.0.post_files(job.request).map_err(|_| CoreError::Unreachable)?;
            self.lock().uploaded(&carrier, job.upload, &answer)?;
        }
        loop {
            let job = self.lock().next_download()?;
            let Some(job) = job else { break };
            let answer = Zeroizing::new(carrier.0.post_files(job.request).map_err(|_| CoreError::Unreachable)?);
            arrived.extend(self.lock().downloaded(&carrier, job.download, &answer)?);
        }
        Ok(events(arrived))
    }

    pub fn read_group_file(&self, message: i64) -> Result<Vec<u8>, CoreError> {
        Ok(self.lock().read_group_file(message)?.to_vec())
    }

    pub fn groups(&self) -> Result<Vec<GroupRecord>, CoreError> {
        Ok(self
            .lock()
            .groups()?
            .into_iter()
            .map(|g: groups::Group| GroupRecord {
                id: g.id,
                name: g.name,
                members: g
                    .members
                    .into_iter()
                    .map(|m| GroupMemberRecord {
                        address: m.address,
                        admin: m.admin,
                        me: m.me,
                    })
                    .collect(),
                gone: g.gone,
            })
            .collect())
    }

    pub fn group_messages(&self, group: i64) -> Result<Vec<GroupMessageRecord>, CoreError> {
        Ok(self
            .lock()
            .group_messages(group)?
            .into_iter()
            .map(|m| GroupMessageRecord {
                id: m.id,
                sender: m.sender,
                outgoing: m.outgoing,
                left: m.left,
                text: m.text,
                sent_at: m.sent_at,
                stored_at: m.stored_at,
                received_by: m.received_by,
                file: m.file.map(|f| FileRecord {
                    name: f.name,
                    mime: f.mime,
                    size: f.size,
                    stored: f.stored,
                }),
                failed: m.failed,
            })
            .collect())
    }

    /// The call log, newest first.
    pub fn call_log(&self) -> Result<Vec<CallLogRecord>, CoreError> {
        Ok(self
            .lock()
            .call_log()?
            .into_iter()
            .map(|c| CallLogRecord {
                id: c.id,
                contact: c.contact,
                group: c.group,
                kind: match c.kind {
                    call_log::CallKind::Outgoing => CallKind::Outgoing,
                    call_log::CallKind::Incoming => CallKind::Incoming,
                    call_log::CallKind::Missed => CallKind::Missed,
                },
                video: c.video,
                started_at: c.started_at,
                duration_ms: c.duration_ms,
            })
            .collect())
    }

    pub fn contacts(&self) -> Result<Vec<ContactRecord>, CoreError> {
        Ok(self
            .lock()
            .contacts()?
            .into_iter()
            .map(|c| ContactRecord {
                id: c.id,
                address: c.address,
                added_at: c.added_at,
                blocked: c.blocked,
            })
            .collect())
    }

    pub fn requests(&self) -> Result<Vec<RequestRecord>, CoreError> {
        Ok(self
            .lock()
            .requests()?
            .into_iter()
            .map(|r| RequestRecord {
                id: r.id,
                address: r.address,
                received_at: r.received_at,
            })
            .collect())
    }

    pub fn messages(&self, contact: i64) -> Result<Vec<MessageRecord>, CoreError> {
        Ok(self
            .lock()
            .messages(contact)?
            .into_iter()
            .map(|m: mailbox::Message| MessageRecord {
                id: m.id,
                contact: m.contact,
                outgoing: m.outgoing,
                text: m.text,
                sent_at: m.sent_at,
                stored_at: m.stored_at,
                delivered: m.delivered,
                file: m.file.map(|f| FileRecord {
                    name: f.name,
                    mime: f.mime,
                    size: f.size,
                    stored: f.stored,
                }),
                failed: m.failed,
                expired: m.expired,
            })
            .collect())
    }

    /// The user played a voice message; a talk's that came goes 15 minutes from the first time.
    pub fn voice_played(&self, message: i64) -> Result<(), CoreError> {
        Ok(self.lock().voice_played(message)?)
    }

    /// Deletes talks' voice messages played 15 minutes ago; true if any went. Every minute or so.
    pub fn expire_voice(&self) -> Result<bool, CoreError> {
        Ok(self.lock().expire_voice()?)
    }
}

impl CoreDevice {
    fn lock(&self) -> MutexGuard<'_, Device> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
