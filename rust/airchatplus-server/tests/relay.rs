//! Relay rooms end to end (protocol §15.2): a real server on a local port and WebSocket clients in
//! the members' places.

use std::{net::SocketAddr, time::Duration};

use airchat_protocol::relay::{Invite, JoinAnswer, Purpose};
use airchatplus_server::{http, service::Service, store::Store};
use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start() -> SocketAddr {
    let service = Service::new("chat.example.org".into(), Store::in_memory().unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = http::app(service).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

/// Joins the room of `invite`; the socket.
async fn join(address: SocketAddr, invite: &Invite) -> Socket {
    let (mut socket, _) = connect_async(format!("ws://{address}/v1/relay")).await.unwrap();
    let frame = invite.join(1).unwrap().encode();
    socket.send(Message::Binary(frame.into())).await.unwrap();
    socket
}

async fn next(socket: &mut Socket) -> Option<Vec<u8>> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("in time")
        {
            Some(Ok(Message::Binary(bytes))) => return Some(bytes.to_vec()),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            _ => return None,
        }
    }
}

async fn answer(socket: &mut Socket) -> JoinAnswer {
    JoinAnswer::decode(&next(socket).await.expect("an answer")).unwrap()
}

async fn send(socket: &mut Socket, bytes: &[u8]) {
    socket.send(Message::Binary(bytes.to_vec().into())).await.unwrap();
}

#[tokio::test]
async fn two_meet_and_frames_pass_unchanged() {
    let address = start().await;
    let invite = Invite::new(2, Purpose::File, [1; 16]).unwrap();
    let mut a = join(address, &invite).await;
    let mut b = join(address, &invite).await;
    assert_eq!(answer(&mut a).await, JoinAnswer::Ready);
    assert_eq!(answer(&mut b).await, JoinAnswer::Ready);
    send(&mut a, b"from a").await;
    assert_eq!(next(&mut b).await.unwrap(), b"from a");
    send(&mut b, &[0; 20_000]).await;
    assert_eq!(next(&mut a).await.unwrap(), vec![0; 20_000]);
    // One leaves: the room of two closes.
    a.close(None).await.unwrap();
    assert!(next(&mut b).await.is_none());
}

#[tokio::test]
async fn the_last_frames_of_one_who_leaves_still_arrive() {
    let address = start().await;
    for round in 0..20u8 {
        let invite = Invite::new(2, Purpose::Call, [round; 16]).unwrap();
        let mut a = join(address, &invite).await;
        let mut b = join(address, &invite).await;
        assert_eq!(answer(&mut a).await, JoinAnswer::Ready);
        assert_eq!(answer(&mut b).await, JoinAnswer::Ready);
        // A sends its last frames and goes at once, as a hang up does.
        for n in 0..5u8 {
            send(&mut a, &[n; 100]).await;
        }
        a.close(None).await.unwrap();
        for n in 0..5u8 {
            assert_eq!(next(&mut b).await.unwrap(), vec![n; 100], "round {round}");
        }
        assert!(next(&mut b).await.is_none());
    }
}

#[tokio::test]
async fn strangers_and_one_too_many_are_refused() {
    let address = start().await;
    let invite = Invite::new(2, Purpose::Call, [2; 16]).unwrap();
    let mut a = join(address, &invite).await;
    // The same room with another token.
    let mut forged = invite.clone();
    forged.token = Invite::new(2, Purpose::Call, [2; 16]).unwrap().token;
    let mut stranger = join(address, &forged).await;
    assert_eq!(answer(&mut stranger).await, JoinAnswer::Refused);
    let mut b = join(address, &invite).await;
    assert_eq!(answer(&mut a).await, JoinAnswer::Ready);
    assert_eq!(answer(&mut b).await, JoinAnswer::Ready);
    let mut third = join(address, &invite).await;
    assert_eq!(answer(&mut third).await, JoinAnswer::Refused);
}

#[tokio::test]
async fn a_group_room_passes_frames_to_everyone_else() {
    let address = start().await;
    let invite = Invite::new(3, Purpose::Call, [3; 16]).unwrap();
    let mut a = join(address, &invite).await;
    let mut b = join(address, &invite).await;
    let mut c = join(address, &invite).await;
    for socket in [&mut a, &mut b, &mut c] {
        assert_eq!(answer(socket).await, JoinAnswer::Ready);
    }
    send(&mut b, b"to all").await;
    assert_eq!(next(&mut a).await.unwrap(), b"to all");
    assert_eq!(next(&mut c).await.unwrap(), b"to all");
    // One of three leaves; two remain and still talk.
    b.close(None).await.unwrap();
    send(&mut a, b"still here").await;
    assert_eq!(next(&mut c).await.unwrap(), b"still here");
}

#[tokio::test]
async fn a_group_call_room_is_ready_at_once_and_takes_members_as_they_come() {
    let address = start().await;
    let invite = Invite::new(4, Purpose::Call, [5; 16]).unwrap();
    let mut a = join(address, &invite).await;
    assert_eq!(answer(&mut a).await, JoinAnswer::Ready, "alone, and ready");
    send(&mut a, b"to nobody").await;
    let mut b = join(address, &invite).await;
    assert_eq!(answer(&mut b).await, JoinAnswer::Ready);
    send(&mut a, b"to b").await;
    assert_eq!(
        next(&mut b).await.unwrap(),
        b"to b",
        "what came before b joined is not b's"
    );
    let mut c = join(address, &invite).await;
    assert_eq!(answer(&mut c).await, JoinAnswer::Ready);
    send(&mut b, b"to a and c").await;
    assert_eq!(next(&mut a).await.unwrap(), b"to a and c");
    assert_eq!(next(&mut c).await.unwrap(), b"to a and c");
    let mut d = join(address, &invite).await;
    assert_eq!(answer(&mut d).await, JoinAnswer::Ready);
    // Full at four.
    let mut e = join(address, &invite).await;
    assert_eq!(answer(&mut e).await, JoinAnswer::Refused);
}

#[tokio::test]
async fn a_room_nobody_else_joined_is_gone_when_its_opener_leaves() {
    let address = start().await;
    let invite = Invite::new(2, Purpose::File, [4; 16]).unwrap();
    let a = join(address, &invite).await;
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The same room id with a new token opens a new room: the old one is gone.
    let mut fresh = invite.clone();
    fresh.token = Invite::new(2, Purpose::File, [4; 16]).unwrap().token;
    let mut x = join(address, &fresh).await;
    let mut y = join(address, &fresh).await;
    assert_eq!(answer(&mut x).await, JoinAnswer::Ready);
    assert_eq!(answer(&mut y).await, JoinAnswer::Ready);
}

#[tokio::test]
async fn a_member_gone_silent_is_dropped_and_the_room_can_be_joined_again() {
    let address = start().await;
    let invite = Invite::new(2, Purpose::Call, [9; 16]).unwrap();
    let mut a = join(address, &invite).await;
    let mut b = join(address, &invite).await;
    assert_eq!(answer(&mut a).await, JoinAnswer::Ready);
    assert_eq!(answer(&mut b).await, JoinAnswer::Ready);
    // A's network goes: it reads nothing and answers no ping. B is told within about 15 s.
    let gone = tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            match b.next().await {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => return,
            }
        }
    });
    gone.await.expect("the room closes");
    drop(a);
    // Both come back to the same room with its token, and it is ready again.
    let mut a = join(address, &invite).await;
    let mut b = join(address, &invite).await;
    assert_eq!(answer(&mut a).await, JoinAnswer::Ready);
    assert_eq!(answer(&mut b).await, JoinAnswer::Ready);
}
