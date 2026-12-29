//! Who an HTTP request came from.

use net::http::Request;
use std::net::SocketAddr;
use std::sync::Arc;

/// Who a request came from: the address its connection is from, and what
/// the connection's TLS proved of the client, under the names the identity
/// gates read (`context::property`) — nothing in the clear.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Peer {
    pub(super) address: SocketAddr,
    pub(super) proved: Arc<[(String, String)]>,
}

impl Peer {
    /// The client at `address`, of whom TLS `proved` this.
    #[must_use]
    pub fn proven(address: SocketAddr, proved: &[(String, String)]) -> Self {
        Self {
            address,
            proved: proved.into(),
        }
    }

    /// The address its connection is from.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }
}

/// The client of a connection in the clear.
impl From<SocketAddr> for Peer {
    fn from(address: SocketAddr) -> Self {
        Self::proven(address, &[])
    }
}

/// Its address, as an origin names it.
impl std::fmt::Display for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.address.fmt(f)
    }
}

/// Where a request came from: `http://<peer><target>`.
#[must_use]
pub fn origin(request: &Request, peer: &Peer) -> String {
    format!("http://{peer}{}", request.target())
}
