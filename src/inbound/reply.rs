//! The answer one caller waits for, given once its receive cycle has ended,
//! in the version the caller speaks.

use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use xcore::lock::Locked;

use net::http::{Response, write_response};
use transport::answer::Answer;
use transport::error::Result;
use transport::{Acknowledgement, Verdict};

use super::{Line, Speaking, closes};

/// The answer one caller waits for: given once, after the receive cycle.
/// Dropped unanswered, it lets the caller go — the connection is shut
/// ([`Answer`]) — so a caller is never left holding a request nobody will
/// answer.
pub struct Reply {
    pub(super) line: Arc<Mutex<Line>>,
    /// The connection held for the answer, busy until it is given.
    pub(super) answer: Answer,
    /// The HTTP/2 stream the request came on; `None` is HTTP/1.1.
    pub(super) stream: Option<u32>,
    /// Whether the caller said this request is its last.
    pub(super) last: bool,
}

impl Reply {
    /// Answer the caller with `response`, taken: never copied to be written.
    ///
    /// # Errors
    /// Where the connection broke before the answer was written.
    pub fn answer(self, response: Response) -> Result<()> {
        self.answer
            .with(|probe| written(&self.line, probe, self.stream, self.last, response))
    }

    /// The acknowledgement an arrival carries: the caller is answered with
    /// what `answer` makes of the verdict.
    #[must_use]
    pub fn acknowledgement(
        self,
        answer: impl FnOnce(Verdict) -> Response + Send + 'static,
    ) -> Acknowledgement {
        Acknowledgement::deferred(move |verdict| self.answer(answer(verdict)))
    }
}

/// `response` written on `line` in the version it speaks — on the HTTP/2
/// `stream`, or HTTP/1.1 where there is none — and the connection shut by
/// `probe` where the caller said this request is its `last` or the
/// response closes it.
fn written(
    line: &Mutex<Line>,
    probe: &TcpStream,
    stream: Option<u32>,
    last: bool,
    mut response: Response,
) -> Result<()> {
    let mut line = line.locked();
    match (&mut line.speaking, stream) {
        (Speaking::One(reader), None) => {
            if !last && response.header_value("connection").is_none() {
                response = response.header("Connection", "keep-alive");
            }
            write_response(reader.get_mut(), &response)?;
            if last || closes(response.header_value("connection")) {
                line.speaking = Speaking::Spent;
                drop(line);
                drop(probe.shutdown(Shutdown::Both));
            }
            Ok(())
        }
        (Speaking::Two(server), Some(stream)) => Ok(server.respond(stream, &response)?),
        _ => Ok(()),
    }
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("stream", &self.stream)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}
