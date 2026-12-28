//! What a request carries, as a connection writes it.

use std::io::Write;

use transport::Outgoing;
use transport::error::Result;

/// A request's body as a connection writes it: its length, known before
/// its first byte and written as the request's framing, and its bytes from
/// their start, written on as often as an attempt asks — on a kept
/// connection, and again on a new one where that one failed.
pub trait Body {
    /// Its length in bytes.
    fn length(&self) -> u64;

    /// Its bytes from their start, written on `sink` as they are read.
    ///
    /// # Errors
    /// Where they could not be read, were not of their length, or `sink`
    /// refused them, judged where it was met.
    fn write_to(&self, sink: &mut dyn Write) -> Result<()>;
}

/// A Message as the runtime hands a send, or bytes held: read a piece at a
/// time ([`Outgoing::write_to`]), never whole.
impl Body for Outgoing<'_> {
    fn length(&self) -> u64 {
        Outgoing::length(self)
    }

    fn write_to(&self, sink: &mut dyn Write) -> Result<()> {
        Outgoing::write_to(self, sink)?;
        self.report(transport::outgoing::Delivery::Unconfirmed);
        Ok(())
    }
}
