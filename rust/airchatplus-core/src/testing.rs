//! Test helpers: the real server, in process, as the transport.

use std::{
    cell::{Cell, RefCell},
    net::{IpAddr, Ipv4Addr},
    time::Instant,
};

use airchat_protocol::{
    account::{Answer, Request},
    crypto::pin::PinParams,
};
use airchatplus_server::{service::Service, store::Store};

use crate::account::{Transport, Unreachable};

pub const SERVER: &str = "chat.example.org";
pub const PASSWORD: &str = "correct horse battery staple";
/// Cheap parameters for the app PIN in tests.
pub const TEST_PIN_PARAMS: PinParams = PinParams {
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
};
pub const TODAY: i64 = 20_000;

/// The real server, in process, recording every request it gets.
pub struct Server {
    pub service: RefCell<Service>,
    pub sent: RefCell<Vec<Vec<u8>>>,
    pub source: Cell<u8>,
}

impl Server {
    pub fn new() -> Self {
        Self {
            service: RefCell::new(Service::new(SERVER.into(), Store::in_memory().unwrap()).unwrap()),
            sent: RefCell::new(Vec::new()),
            source: Cell::new(1),
        }
    }

    /// One request, as a test asks it.
    pub fn ask(&self, request: Request) -> Answer {
        Answer::decode(&self.exchange(&request.encode()).unwrap()).unwrap()
    }
}

impl Transport for Server {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.sent.borrow_mut().push(request.to_vec());
        let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, self.source.get()));
        Ok(self.service.borrow_mut().handle(request, source, Instant::now(), TODAY))
    }

    fn files(&self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, self.source.get()));
        Ok(self.service.borrow_mut().handle_file(request, source, Instant::now()))
    }
}

/// A server nobody reaches.
pub struct Down;

impl Transport for Down {
    fn exchange(&self, _: &[u8]) -> Result<Vec<u8>, Unreachable> {
        Err(Unreachable)
    }

    fn files(&self, _: &[u8]) -> Result<Vec<u8>, Unreachable> {
        Err(Unreachable)
    }
}
