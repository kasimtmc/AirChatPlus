//! Runs the AirChat+ server.
//!
//! ```text
//! airchatplus-server --server chat.example.org --cert cert.pem --key key.pem
//!     [--listen 0.0.0.0:8443] [--db airchatplus.db]
//! airchatplus-server --server dev.local --insecure-http [--listen 0.0.0.0:8080]   (development only)
//! ```
//!
//! It logs nothing about requests: no addresses, no names, no times (requirement S-5). Rate limits
//! use source addresses in memory, so run it directly, not behind a proxy that hides them.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use airchatplus_server::{service::Service, store::Store};
use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::header,
    response::IntoResponse,
    routing::post,
};

/// The largest request of §13: a sign in with a re-key.
const MAX_BODY: usize = 1024;

struct Config {
    server: String,
    listen: SocketAddr,
    db: PathBuf,
    tls: Option<(PathBuf, PathBuf)>,
}

fn config() -> Result<Config, String> {
    let mut args = std::env::args().skip(1);
    let (mut server, mut listen, mut db, mut cert, mut key, mut insecure) = (None, None, None, None, None, false);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--server" => server = Some(value()?),
            "--listen" => listen = Some(value()?.parse().map_err(|_| "--listen takes host:port")?),
            "--db" => db = Some(PathBuf::from(value()?)),
            "--cert" => cert = Some(PathBuf::from(value()?)),
            "--key" => key = Some(PathBuf::from(value()?)),
            "--insecure-http" => insecure = true,
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    let tls = match (cert, key, insecure) {
        (Some(cert), Some(key), false) => Some((cert, key)),
        (None, None, true) => None,
        _ => return Err("give --cert and --key, or --insecure-http for development".into()),
    };
    let default_port = if tls.is_some() { 8443 } else { 8080 };
    Ok(Config {
        server: server.ok_or("--server is required")?,
        listen: listen.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], default_port))),
        db: db.unwrap_or_else(|| PathBuf::from("airchatplus.db")),
        tls,
    })
}

type Shared = Arc<Mutex<Service>>;

async fn account(
    State(service): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> impl IntoResponse {
    // Slow hashes run here: off the async workers.
    let answer = tokio::task::spawn_blocking(move || {
        let today = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() / 86_400);
        let mut service = service.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        service.handle(&body, peer.ip(), Instant::now(), i64::try_from(today).unwrap_or(0))
    })
    .await
    .unwrap_or_default();
    ([(header::CONTENT_TYPE, "application/octet-stream")], answer)
}

#[tokio::main]
async fn main() {
    let config = match config() {
        Ok(config) => config,
        Err(problem) => {
            eprintln!("airchatplus-server: {problem}");
            std::process::exit(2);
        }
    };
    let service = Store::open(&config.db)
        .map_err(|e| e.to_string())
        .and_then(|store| Service::new(config.server.clone(), store).map_err(|e| e.to_string()));
    let service = match service {
        Ok(service) => Arc::new(Mutex::new(service)),
        Err(problem) => {
            eprintln!("airchatplus-server: {problem}");
            std::process::exit(1);
        }
    };
    let app = Router::new()
        .route("/v1/account", post(account))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(service)
        .into_make_service_with_connect_info::<SocketAddr>();
    eprintln!("airchatplus-server: {} on {}", config.server, config.listen);
    let served = match config.tls {
        Some((cert, key)) => match axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await {
            Ok(tls) => axum_server::bind_rustls(config.listen, tls).serve(app).await,
            Err(problem) => Err(problem),
        },
        None => {
            eprintln!("airchatplus-server: plain HTTP, for development only");
            axum_server::bind(config.listen).serve(app).await
        }
    };
    if let Err(problem) = served {
        eprintln!("airchatplus-server: {problem}");
        std::process::exit(1);
    }
}
