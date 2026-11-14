//! The server's HTTP side: the account endpoint (§13, §14.1, §14.5), one request per `POST`; the
//! mailbox endpoint (§14.6), a WebSocket per signed-in device; and the relay (§15.2), a WebSocket
//! per member of a room.
//!
//! Nothing here logs requests: no addresses, no names, no times (requirement S-5).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use airchat_protocol::{
    account::Failure,
    drop::{MAX_CHUNKS, SEALED_CHUNK_LEN},
    mail::{DeviceFrame, MAIL_SIZES, ServerFrame},
};
use axum::{
    Router,
    body::Bytes,
    extract::{
        ConnectInfo, DefaultBodyLimit, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::header,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use tokio::sync::Notify;

use crate::{relay::Rooms, service::Service, store::Waiting};

/// The largest request: a deposit of the largest mail, with the header and the longest name.
const MAX_BODY: usize = MAIL_SIZES[2] + 512;
/// The largest upload: 64 MiB sealed, and its header (§18.2).
const MAX_FILE_BODY: usize = MAX_CHUNKS as usize * SEALED_CHUNK_LEN + 64;
/// The largest frame a device sends: its first, an `authorized` request.
const MAX_DEVICE_FRAME: usize = 1024;
/// The largest frame a relay passes on: a link record of a video part with room to spare (§6.4,
/// §8.6).
const MAX_RELAY_FRAME: usize = 64 * 1024;
/// How long a device has to answer the mailbox challenge.
const OPEN_TIMEOUT: Duration = Duration::from_secs(30);
/// How often an open mailbox connection checks that its session still holds, besides whenever it
/// is woken.
const SESSION_CHECK: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Shared {
    service: Arc<Mutex<Service>>,
    rooms: Rooms,
    /// Wakes the mailbox connections of an account when something arrives for it or one of its
    /// sessions ends.
    wakers: Arc<Mutex<HashMap<String, Arc<Notify>>>>,
}

impl Shared {
    fn service(&self) -> MutexGuard<'_, Service> {
        self.service.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn waker(&self, name: &str) -> Arc<Notify> {
        let mut wakers = self.wakers.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        wakers.entry(name.to_owned()).or_default().clone()
    }

    fn wake(&self, names: Vec<String>) {
        let wakers = self.wakers.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for name in names {
            if let Some(waker) = wakers.get(&name) {
                waker.notify_waiters();
            }
        }
    }

    /// Runs `work` on the service off the async workers (slow hashes, the database).
    async fn with_service<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Service) -> T + Send + 'static,
    ) -> Option<T> {
        let shared = self.clone();
        tokio::task::spawn_blocking(move || work(&mut shared.service()))
            .await
            .ok()
    }
}

/// The day number records are kept at (days since 1970).
pub fn today() -> i64 {
    let days = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() / 86_400);
    i64::try_from(days).unwrap_or(0)
}

/// The routes, and a daily task that deletes mail past its time (M-5). Serve it with
/// `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn app(service: Service) -> Router {
    let shared = Shared {
        service: Arc::new(Mutex::new(service)),
        rooms: Rooms::default(),
        wakers: Arc::default(),
    };
    let expiring = shared.clone();
    tokio::spawn(async move {
        let mut daily = tokio::time::interval(Duration::from_secs(3600));
        loop {
            daily.tick().await;
            expiring.with_service(|service| service.expire(today())).await;
        }
    });
    Router::new()
        .route("/v1/account", post(account))
        .route("/v1/mailbox", get(mailbox))
        .route("/v1/relay", get(relay))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .route("/v1/files", post(files).layer(DefaultBodyLimit::max(MAX_FILE_BODY)))
        .with_state(shared)
}

async fn account(
    State(shared): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> impl IntoResponse {
    let (answer, changes) = shared
        .with_service(move |service| {
            let answer = service.handle(&body, peer.ip(), Instant::now(), today());
            (answer, service.take_changes())
        })
        .await
        .unwrap_or_default();
    shared.wake(changes);
    ([(header::CONTENT_TYPE, "application/octet-stream")], answer)
}

async fn files(
    State(shared): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> impl IntoResponse {
    let answer = shared
        .with_service(move |service| service.handle_file(&body, peer.ip(), Instant::now()))
        .await
        .unwrap_or_default();
    ([(header::CONTENT_TYPE, "application/octet-stream")], answer)
}

async fn relay(
    State(shared): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    upgrade: WebSocketUpgrade,
) -> Response {
    let source = peer.ip();
    let allowed = shared
        .with_service(move |service| service.may_join(source, Instant::now()))
        .await
        .unwrap_or(false);
    if !allowed {
        return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    upgrade
        .max_message_size(MAX_RELAY_FRAME)
        .on_upgrade(move |socket| crate::relay::serve(socket, shared.rooms))
}

async fn mailbox(State(shared): State<Shared>, upgrade: WebSocketUpgrade) -> Response {
    upgrade
        .max_message_size(MAX_DEVICE_FRAME)
        .on_upgrade(move |socket| serve_mailbox(socket, shared))
}

/// One device's mailbox connection (§14.6). Ends at the first error or unknown frame.
async fn serve_mailbox(mut socket: WebSocket, shared: Shared) {
    let Some(Ok(nonce)) = shared
        .with_service(|service| service.mailbox_challenge(Instant::now()))
        .await
    else {
        return;
    };
    if send(&mut socket, ServerFrame::Challenge { nonce }).await.is_err() {
        return;
    }
    let first = tokio::time::timeout(OPEN_TIMEOUT, socket.recv()).await;
    let Ok(Some(Ok(Message::Binary(first)))) = first else {
        return;
    };
    let opened = match DeviceFrame::decode(&first) {
        Ok(DeviceFrame::Authorized(authorized)) => shared
            .with_service(move |service| service.open_mailbox(&authorized, &nonce, Instant::now(), today()))
            .await
            .unwrap_or(Err(Failure::Malformed)),
        _ => Err(Failure::Malformed),
    };
    let (name, token_hash) = match opened {
        Ok(opened) => opened,
        Err(failure) => {
            let _ = send(
                &mut socket,
                ServerFrame::Failure {
                    failure,
                    retry_after: 0,
                },
            )
            .await;
            return;
        }
    };
    if send(&mut socket, ServerFrame::Done).await.is_err() {
        return;
    }
    let waker = shared.waker(&name);
    let mut sent = 0;
    let mut session_check = tokio::time::interval(SESSION_CHECK);
    loop {
        // Registered before looking, so nothing that arrives meanwhile is missed.
        let woken = waker.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        loop {
            let after = sent;
            let looking = name.clone();
            let Some(Ok(batch)) = shared
                .with_service(move |service| service.waiting(&looking, after))
                .await
            else {
                return;
            };
            if batch.is_empty() {
                break;
            }
            for waiting in batch {
                let (id, frame) = match waiting {
                    Waiting::Mail { id, mail } => (
                        id,
                        ServerFrame::Mail {
                            id: id.unsigned_abs(),
                            mail,
                        },
                    ),
                    Waiting::Request { id, request } => (
                        id,
                        ServerFrame::Request {
                            id: id.unsigned_abs(),
                            request,
                        },
                    ),
                };
                if send(&mut socket, frame).await.is_err() {
                    return;
                }
                sent = id;
            }
        }
        tokio::select! {
            () = &mut woken => {
                // Woken by a session ending, perhaps this one's.
                let holds = shared.with_service(move |service| service.session_holds(&token_hash)).await;
                if holds != Some(true) {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            }
            received = socket.recv() => {
                let frame = match received {
                    Some(Ok(Message::Binary(frame))) => frame,
                    // Keep-alives; the WebSocket layer answers pings itself.
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    _ => return,
                };
                let Ok(DeviceFrame::Taken { id }) = DeviceFrame::decode(&frame) else {
                    return;
                };
                let Ok(id) = i64::try_from(id) else {
                    return;
                };
                let taking = name.clone();
                if !matches!(shared.with_service(move |service| service.taken(&taking, id)).await, Some(Ok(()))) {
                    return;
                }
            }
            _ = session_check.tick() => {
                let holds = shared.with_service(move |service| service.session_holds(&token_hash)).await;
                if holds != Some(true) {
                    let _ = socket.send(Message::Close(None)).await;
                    return;
                }
            }
        }
    }
}

async fn send(socket: &mut WebSocket, frame: ServerFrame) -> Result<(), axum::Error> {
    socket.send(Message::Binary(frame.encode().into())).await
}
