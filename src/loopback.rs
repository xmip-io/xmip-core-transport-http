//! The transport as its own far end (ADR-0051): a listener bound on an
//! ephemeral local port, waiting for its one request.

use std::net::TcpListener;

use transport::error::Result;
use transport::listening::Listening;
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Transport};

use crate::{HttpTransport, server};

impl HttpTransport {
    /// Both ends on this machine: an ephemeral local port, the loopback
    /// timeout on the accept, the connect and the reads.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("127.0.0.1:0").timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Loopback for HttpTransport {
    /// The peer, and the request line: what every request says of its
    /// sender before any header does (`server::arrived`).
    fn arrival_identity(&self) -> ArrivalIdentity {
        server::REQUEST
    }

    /// A bound listener waiting for its one request.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        let transport = self.clone();
        Ok(Box::new(Listening::new(
            move |listener: &TcpListener| transport.accept_one(listener),
            self.bind()?,
        )))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        Self::loopback().send(&format!("http://{address}/round-trip"), payload)
    }
}
