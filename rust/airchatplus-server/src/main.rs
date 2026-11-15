//! Runs the AirChat+ server.
//!
//! ```text
//! airchatplus-server --server chat.example.org --acme admin@example.org
//!     [--acme-cache acme] [--acme-staging] [--listen [::]:443] [--db airchatplus.db]
//! airchatplus-server --server chat.example.org --cert cert.pem --key key.pem
//!     [--listen [::]:8443] [--db airchatplus.db]
//! airchatplus-server --server dev.local --insecure-http [--listen 0.0.0.0:8080]   (development only)
//! ```
//!
//! With `--acme` the server gets its certificate for `--server` from Let's Encrypt (its staging CA
//! with `--acme-staging`) and renews it, answering the CA's TLS-ALPN-01 challenge on its own port,
//! which must therefore be 443 as the world sees it. The account and certificate keys are kept in
//! `--acme-cache`.
//!
//! Accounts on `POST /v1/account`, mailboxes on the WebSocket `/v1/mailbox`. It logs nothing about
//! requests: no addresses, no names, no times (requirement S-5). Rate limits use source addresses in
//! memory, so run it directly, not behind a proxy that hides them.

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use airchatplus_server::{http, service::Service, store::Store};
use futures_util::StreamExt;
use rustls_acme::{AcmeConfig, caches::DirCache};

/// How the server gets its certificate.
enum Tls {
    /// From an ACME CA: the contact address, the cache directory, and whether to use staging.
    Acme(String, PathBuf, bool),
    /// From files: certificate chain and key, PEM.
    Files(PathBuf, PathBuf),
    /// None: plain HTTP, for development only.
    Insecure,
}

struct Config {
    server: String,
    listen: SocketAddr,
    db: PathBuf,
    tls: Tls,
}

fn config() -> Result<Config, String> {
    let mut args = std::env::args().skip(1);
    let (mut server, mut listen, mut db, mut cert, mut key, mut insecure) = (None, None, None, None, None, false);
    let (mut acme, mut acme_cache, mut staging) = (None, None, false);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--server" => server = Some(value()?),
            "--listen" => listen = Some(value()?.parse().map_err(|_| "--listen takes host:port")?),
            "--db" => db = Some(PathBuf::from(value()?)),
            "--cert" => cert = Some(PathBuf::from(value()?)),
            "--key" => key = Some(PathBuf::from(value()?)),
            "--insecure-http" => insecure = true,
            "--acme" => acme = Some(value()?),
            "--acme-cache" => acme_cache = Some(PathBuf::from(value()?)),
            "--acme-staging" => staging = true,
            _ => return Err(format!("unknown argument {arg}")),
        }
    }
    let tls = match (acme, cert, key, insecure) {
        (Some(contact), None, None, false) => Tls::Acme(contact, acme_cache.unwrap_or_else(|| "acme".into()), staging),
        (None, Some(cert), Some(key), false) => Tls::Files(cert, key),
        (None, None, None, true) => Tls::Insecure,
        _ => return Err("give --acme, or --cert and --key, or --insecure-http for development".into()),
    };
    let default_port = match tls {
        Tls::Acme(..) => 443,
        Tls::Files(..) => 8443,
        Tls::Insecure => 8080,
    };
    Ok(Config {
        server: server.ok_or("--server is required")?,
        listen: listen.unwrap_or_else(|| SocketAddr::from(([0u16; 8], default_port))),
        db: db.unwrap_or_else(|| PathBuf::from("airchatplus.db")),
        tls,
    })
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
        Ok(service) => service,
        Err(problem) => {
            eprintln!("airchatplus-server: {problem}");
            std::process::exit(1);
        }
    };
    let app = http::app(service).into_make_service_with_connect_info::<SocketAddr>();
    eprintln!("airchatplus-server: {} on {}", config.server, config.listen);
    let served = match config.tls {
        Tls::Acme(contact, cache, staging) => {
            let tls = acme(config.server.clone(), contact, cache, staging);
            axum_server::bind_rustls(config.listen, tls).serve(app).await
        }
        Tls::Files(cert, key) => match axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await {
            Ok(tls) => axum_server::bind_rustls(config.listen, tls).serve(app).await,
            Err(problem) => Err(problem),
        },
        Tls::Insecure => {
            eprintln!("airchatplus-server: plain HTTP, for development only");
            axum_server::bind(config.listen).serve(app).await
        }
    };
    if let Err(problem) = served {
        eprintln!("airchatplus-server: {problem}");
        std::process::exit(1);
    }
}

/// TLS with a certificate for `domain` from an ACME CA, fetched now and renewed before it runs out.
/// One configuration serves both the clients and the CA's TLS-ALPN-01 challenge: the certificate
/// resolver answers a client that asks for `acme-tls/1` with the challenge's certificate.
fn acme(domain: String, contact: String, cache: PathBuf, staging: bool) -> axum_server::tls_rustls::RustlsConfig {
    let mut state = AcmeConfig::new([domain])
        .contact_push(format!("mailto:{contact}"))
        .cache(DirCache::new(cache))
        .directory_lets_encrypt(!staging)
        .state();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the provider's defaults")
        .with_no_client_auth()
        .with_cert_resolver(state.resolver());
    tls.alpn_protocols = vec![b"http/1.1".to_vec(), rustls_acme::acme::ACME_TLS_ALPN_NAME.to_vec()];
    tokio::spawn(async move {
        while let Some(event) = state.next().await {
            match event {
                Ok(event) => eprintln!("airchatplus-server: certificate: {event:?}"),
                Err(problem) => eprintln!("airchatplus-server: certificate: {problem}"),
            }
        }
    });
    axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls))
}
