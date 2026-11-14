//! The mailbox connection end to end (protocol §14.6): a real server on a local port, deposits over
//! HTTP, and a WebSocket client in the device's place.

use std::{net::SocketAddr, time::Duration};

use airchat_protocol::{
    account::{Action, Answer, Authorized, Failure, Params, Register, Rekey, Request, SignIn},
    crypto::SecretBytes,
    identity::Identity,
    mail::{self, DeviceFrame, ServerFrame},
};
use airchatplus_server::{http, service::Service, store::Store};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

const SERVER: &str = "chat.example.org";
type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start() -> SocketAddr {
    let service = Service::new(SERVER.into(), Store::in_memory().unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = http::app(service).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    address
}

/// One `POST /v1/account`, by hand: the server speaks plain HTTP/1.1 here.
async fn post(address: SocketAddr, request: Request) -> Answer {
    let body = request.encode();
    let mut stream = TcpStream::connect(address).await.unwrap();
    let head = format!(
        "POST /v1/account HTTP/1.1\r\nHost: test\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let split = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    Answer::decode(&response[split..]).unwrap()
}

fn key(byte: u8) -> SecretBytes<32> {
    SecretBytes::from_slice(&[byte; 32]).unwrap()
}

fn identity(byte: u8) -> Identity {
    Identity::from_seed(key(byte))
}

async fn challenge(address: SocketAddr) -> [u8; 32] {
    match post(address, Request::ChallengeRequest).await {
        Answer::Challenge { nonce } => nonce,
        other => panic!("{other:?}"),
    }
}

/// Registers `name` and sets its delivery key: the session token.
async fn account(address: SocketAddr, me: &Identity, name: &str, delivery_key: u8) -> SecretBytes<32> {
    let password = Rekey {
        salt: [1; 16],
        params: Params::MIN,
        auth_key: key(1),
    };
    let token = match post(
        address,
        Request::Register(Register::new(me, SERVER, name, password).unwrap()),
    )
    .await
    {
        Answer::Session { token, .. } => token,
        other => panic!("{other:?}"),
    };
    let hash = mail::delivery_key_hash(&key(delivery_key));
    let nonce = challenge(address).await;
    let set = Authorized::new(me, SERVER, token.clone(), nonce, Action::SetDeliveryKey { hash }).unwrap();
    assert!(matches!(post(address, Request::Authorized(set)).await, Answer::Done));
    token
}

async fn deposit(address: SocketAddr, name: &str, delivery_key: u8, fill: u8) -> Answer {
    let request = Request::Deposit {
        name: name.into(),
        delivery_key: key(delivery_key),
        mail: vec![fill; 2048],
    };
    post(address, request).await
}

async fn receive(socket: &mut Socket) -> ServerFrame {
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("a frame in time")
        .unwrap()
        .unwrap();
    match message {
        Message::Binary(bytes) => ServerFrame::decode(&bytes).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// Nothing but answers to keep-alives comes for a moment.
async fn nothing_comes(socket: &mut Socket) {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while let Ok(next) = tokio::time::timeout_at(deadline, socket.next()).await {
        assert!(matches!(next, Some(Ok(Message::Pong(_)))), "nothing more: {next:?}");
    }
}

/// Connects and opens the mailbox: the socket and the server's answer to the opening frame.
async fn open(address: SocketAddr, me: &Identity, token: &SecretBytes<32>) -> (Socket, ServerFrame) {
    let (mut socket, _) = connect_async(format!("ws://{address}/v1/mailbox")).await.unwrap();
    let ServerFrame::Challenge { nonce } = receive(&mut socket).await else {
        panic!("no challenge first");
    };
    let authorized = Authorized::new(me, SERVER, token.clone(), nonce, Action::OpenMailbox).unwrap();
    let frame = DeviceFrame::Authorized(Box::new(authorized)).encode();
    socket.send(Message::Binary(frame.into())).await.unwrap();
    let answer = receive(&mut socket).await;
    (socket, answer)
}

async fn take(socket: &mut Socket, id: u64) {
    let frame = DeviceFrame::Taken { id }.encode();
    socket.send(Message::Binary(frame.into())).await.unwrap();
}

#[tokio::test]
async fn mail_reaches_the_connected_device_and_goes_once_taken() {
    let address = start().await;
    let me = identity(1);
    let token = account(address, &me, "kasim", 7).await;

    // Waiting before the device connects.
    assert!(matches!(deposit(address, "kasim", 7, 1).await, Answer::Done));
    let (mut socket, answer) = open(address, &me, &token).await;
    assert!(matches!(answer, ServerFrame::Done));
    let ServerFrame::Mail { id: first, mail } = receive(&mut socket).await else {
        panic!("mail first");
    };
    assert_eq!(mail, vec![1; 2048]);
    nothing_comes(&mut socket).await;

    // Arriving while it is connected: woken at once.
    assert!(matches!(deposit(address, "kasim", 7, 2).await, Answer::Done));
    let ServerFrame::Mail { id: second, mail } = receive(&mut socket).await else {
        panic!("the new mail");
    };
    assert_eq!(mail, vec![2; 2048]);

    // Keep-alives keep it open.
    socket.send(Message::Ping(vec![1].into())).await.unwrap();
    take(&mut socket, first).await;
    nothing_comes(&mut socket).await;
    drop(socket);

    // What was not taken comes again on the next connection; what was taken does not.
    let (mut socket, _) = open(address, &me, &token).await;
    match receive(&mut socket).await {
        ServerFrame::Mail { id, .. } => assert_eq!(id, second),
        other => panic!("{other:?}"),
    }
    take(&mut socket, second).await;
    nothing_comes(&mut socket).await;
}

#[tokio::test]
async fn a_mailbox_opens_only_with_the_session_key() {
    let address = start().await;
    let me = identity(1);
    let token = account(address, &me, "kasim", 7).await;
    let (_, answer) = open(address, &identity(2), &token).await;
    assert!(matches!(
        answer,
        ServerFrame::Failure {
            failure: Failure::SessionRefused,
            ..
        }
    ));
    let (_, answer) = open(address, &me, &key(9)).await;
    assert!(matches!(
        answer,
        ServerFrame::Failure {
            failure: Failure::SessionRefused,
            ..
        }
    ));
}

#[tokio::test]
async fn signing_in_elsewhere_closes_the_old_mailbox() {
    let address = start().await;
    let old = identity(1);
    let token = account(address, &old, "kasim", 7).await;
    let (mut socket, _) = open(address, &old, &token).await;
    let new = identity(2);
    let nonce = challenge(address).await;
    let sign_in = SignIn::new(&new, SERVER, "kasim", key(1), nonce, None).unwrap();
    assert!(matches!(
        post(address, Request::SignIn(sign_in)).await,
        Answer::Session { replaced: true, .. }
    ));
    // At once, not at the next minute's check.
    let closed = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap();
    assert!(
        matches!(closed, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
        "{closed:?}"
    );
}
