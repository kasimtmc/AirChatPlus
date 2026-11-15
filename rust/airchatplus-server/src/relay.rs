//! Relay rooms (protocol §15.2), in memory only: members join with the room's token; a room of two
//! waits until both are there, a room of more (a group call, §17.2) is ready at once; then every
//! frame one sends goes to the others in the room, unchanged. Nothing is stored and
//! nothing is logged; a room is gone when it closes.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use airchat_protocol::relay::{Join, JoinAnswer, RoomId};
use axum::extract::ws::{Message, WebSocket};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

/// How long a device has to send its join.
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// A room lives at most this long once open.
const MAX_LIFETIME: Duration = Duration::from_secs(6 * 3600);
/// Frames waiting for a slow member; beyond it the sender waits, a while.
const BACKLOG: usize = 256;
/// How long a frame may take to go out to a member, or into its backlog.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// A member in a ready room is pinged this often, and is gone once silent this long: a device
/// whose network went leaves its place free to join again (§17.1).
const PING_EVERY: Duration = Duration::from_secs(5);
const SILENT_LIMIT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Ready,
    Closed,
}

struct Room {
    join: Join,
    deadline: Instant,
    members: Vec<(u64, mpsc::Sender<Message>)>,
    state: watch::Sender<State>,
}

/// Every open room, by its id.
#[derive(Clone, Default)]
pub struct Rooms(Arc<Mutex<(u64, HashMap<RoomId, Room>)>>);

impl Rooms {
    fn lock(&self) -> MutexGuard<'_, (u64, HashMap<RoomId, Room>)> {
        self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Takes a place in the room `join` names: this member's id, its inbox, and the room's state;
    /// or `None` if the join is refused.
    fn enter(&self, join: Join) -> Option<(u64, mpsc::Receiver<Message>, watch::Receiver<State>)> {
        let mut guard = self.lock();
        let (next, rooms) = &mut *guard;
        *next += 1;
        let me = *next;
        let (inbox_in, inbox) = mpsc::channel(BACKLOG);
        let room = match rooms.get_mut(&join.room) {
            None => {
                let wait = Duration::from_secs(u64::from(join.wait_minutes) * 60);
                let (state, _) = watch::channel(State::Waiting);
                rooms.insert(
                    join.room,
                    Room {
                        deadline: Instant::now() + wait,
                        join: join.clone(),
                        members: Vec::new(),
                        state,
                    },
                );
                rooms.get_mut(&join.room).expect("just inserted")
            }
            Some(room) => {
                let full = room.members.len() >= usize::from(room.join.size);
                // A room of two takes its second member while it waits; a larger one, until full.
                let open = match *room.state.borrow() {
                    State::Waiting => true,
                    State::Ready => room.join.size > 2,
                    State::Closed => false,
                };
                if !room.join.matches(&join) || full || !open {
                    return None;
                }
                room
            }
        };
        room.members.push((me, inbox_in));
        if room.members.len() == usize::from(room.join.size) || room.join.size > 2 {
            room.state.send_replace(State::Ready);
        }
        Some((me, inbox, room.state.subscribe()))
    }

    fn deadline(&self, room: &RoomId) -> Option<Instant> {
        self.lock().1.get(room).map(|room| room.deadline)
    }

    /// The other members' inboxes.
    fn others(&self, room: &RoomId, me: u64) -> Vec<mpsc::Sender<Message>> {
        self.lock()
            .1
            .get(room)
            .map(|room| {
                room.members
                    .iter()
                    .filter(|(id, _)| *id != me)
                    .map(|(_, inbox)| inbox.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A member goes: a room of two closes with it, a larger one when fewer than two remain, and
    /// one still waiting when it empties.
    fn leave(&self, room_id: &RoomId, me: u64) {
        let mut guard = self.lock();
        let rooms = &mut guard.1;
        let Some(room) = rooms.get_mut(room_id) else { return };
        room.members.retain(|(id, _)| *id != me);
        let ready = *room.state.borrow() == State::Ready;
        let close = room.members.is_empty() || (ready && (room.join.size == 2 || room.members.len() < 2));
        if close {
            room.state.send_replace(State::Closed);
            rooms.remove(room_id);
        }
    }
}

/// One device's relay connection (§15.2).
pub async fn serve(mut socket: WebSocket, rooms: Rooms) {
    let Ok(Some(Ok(Message::Binary(first)))) = tokio::time::timeout(JOIN_TIMEOUT, socket.recv()).await else {
        return;
    };
    let Ok(join) = Join::decode(&first) else {
        let _ = socket.send(answer(JoinAnswer::Refused)).await;
        return;
    };
    let room = join.room;
    let Some((me, mut inbox, mut state)) = rooms.enter(join) else {
        let _ = socket.send(answer(JoinAnswer::Refused)).await;
        return;
    };
    run(&mut socket, &rooms, &room, me, &mut inbox, &mut state).await;
    rooms.leave(&room, me);
    let _ = socket.send(Message::Close(None)).await;
}

async fn run(
    socket: &mut WebSocket,
    rooms: &Rooms,
    room: &RoomId,
    me: u64,
    inbox: &mut mpsc::Receiver<Message>,
    state: &mut watch::Receiver<State>,
) {
    // Waiting for the others, until the opener's deadline.
    let Some(deadline) = rooms.deadline(room) else { return };
    loop {
        if *state.borrow_and_update() == State::Ready {
            break;
        }
        tokio::select! {
            changed = state.changed() => if changed.is_err() || *state.borrow() == State::Closed { return },
            () = tokio::time::sleep_until(deadline) => {
                let _ = socket.send(answer(JoinAnswer::Refused)).await;
                return;
            }
            received = socket.recv() => match received {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return,
            },
        }
    }
    if send(socket, answer(JoinAnswer::Ready)).await.is_err() {
        return;
    }
    let end = Instant::now() + MAX_LIFETIME;
    let mut heard = Instant::now();
    let mut ping = tokio::time::interval(PING_EVERY);
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(end) => return,
            _ = ping.tick() => {
                if heard.elapsed() > SILENT_LIMIT || send(socket, Message::Ping(Default::default())).await.is_err() {
                    return;
                }
            }
            changed = state.changed() => if changed.is_err() || *state.borrow() == State::Closed {
                // What the one who left sent before it went still goes, in order: its last words
                // (a call's end, a link's close) must not be lost to the room closing.
                while let Ok(frame) = inbox.try_recv() {
                    if send(socket, frame).await.is_err() {
                        break;
                    }
                }
                return;
            },
            frame = inbox.recv() => match frame {
                Some(frame) => if send(socket, frame).await.is_err() { return },
                None => return,
            },
            received = socket.recv() => match received {
                Some(Ok(frame @ Message::Binary(_))) => {
                    heard = Instant::now();
                    // Those in the room now: a group call's room takes members as they come.
                    for other in &rooms.others(room, me) {
                        // A member that left has no inbox any more; one gone silent is dropped soon.
                        let _ = tokio::time::timeout(SEND_TIMEOUT, other.send(frame.clone())).await;
                    }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => heard = Instant::now(),
                _ => return,
            },
        }
    }
}

/// Sends a frame to this member, unless it takes too long.
async fn send(socket: &mut WebSocket, frame: Message) -> Result<(), ()> {
    match tokio::time::timeout(SEND_TIMEOUT, socket.send(frame)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

fn answer(answer: JoinAnswer) -> Message {
    Message::Binary(answer.encode().into())
}
