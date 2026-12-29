//! The far ends this crate's tests and its timing program both stand up,
//! and the technologies riding on HTTP test against, written once
//! (`test-support`; `doc/governance/rust-style.md` section 5c): never a
//! production build.
#![expect(
    clippy::expect_used,
    reason = "a test's far end: a step that fails fails the test that stood it up, as each \
              function's Panics says"
)]

use std::io::{BufReader, Read};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::thread::JoinHandle;

use net::http::{Request, Response};
use transport::admit::{Admit, Admitting, Answer, Opening};
use transport::made::{Digested, Made};
use transport::{Form, Outgoing, socket};

/// A far end that keeps every connection it accepts and answers every
/// request on it, HTTP/1.1 or HTTP/2 as the connection opens: how many
/// connections it accepted, and how many requests it answered.
///
/// # Panics
///
/// When a connection is not accepted, its first bytes cannot be read, or
/// an HTTP/1.1 answer cannot be written: a test's far end, failing it.
#[must_use]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "counts the requests one test sends, never near usize::MAX"
)]
pub fn keeping(listener: &TcpListener, connections: usize) -> (usize, usize) {
    let mut answered = 0;
    for _ in 0..connections {
        let (stream, _) = socket::accept_tcp(listener, None).expect("accept");
        let (h2, first) = net::http2::sniff(&mut &stream).expect("sniffed");
        let replayed = net::http2::Replayed::new(first, &stream);
        if h2 {
            // Served until the near end lets the connection go, on a
            // clock that never moves: no span of its frames ends.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a near end letting the connection go ends the serving; what it \
                          answered is counted, and how it ended is not what this reads"
            )]
            let _ = net::http2::serve(replayed, Box::new(|| 0), |_| {
                answered += 1;
                Response::new(204)
            });
            continue;
        }
        let mut reader = BufReader::new(replayed);
        while let Ok(Some(_)) = net::http::read_request(&mut reader) {
            let kept = Response::new(200).header(codec::header::CONNECTION, "keep-alive");
            net::http::write_response(reader.get_mut(), &kept).expect("answered");
            answered += 1;
        }
    }
    (connections, answered)
}

/// What a far end that never holds a body took of one request: its head —
/// method, target and headers, its body left empty — and the length and
/// SHA-256 of its body, digested a piece at a time as it came.
#[derive(Debug)]
pub struct Drained {
    pub request: Request,
    pub length: u64,
    pub digest: [u8; 32],
}

/// A far end that answers `requests` HTTP/1.1 requests on the connections
/// it accepts, each `201 Created` with an `ETag` and the connection kept,
/// reading every body by its `Content-Length` a piece at a time into its
/// digest and never holding it: what a test of a send that streams counts
/// this process's allocations beside (open problem 38, 2026-12-02).
///
/// # Panics
///
/// When a connection is not accepted, a head cannot be read, or an answer
/// cannot be written: a test's far end, failing it.
#[must_use]
pub fn drained(listener: &TcpListener, requests: usize) -> Vec<Drained> {
    let mut taken = Vec::with_capacity(requests);
    while taken.len() < requests {
        let (stream, _) = socket::accept_tcp(listener, None).expect("accept");
        let mut reader = BufReader::new(&stream);
        while taken.len() < requests {
            let head = net::head::read_head(&mut reader).expect("a head");
            let Some((line, fields)) = head.split_first() else {
                break;
            };
            let mut words = line.split(' ');
            let method = words.next().unwrap_or_default().to_string();
            let (path, query) = net::http::split_target(words.next().unwrap_or_default());
            let headers = net::head::fields(fields).expect("its fields");
            let request = Request {
                method,
                path,
                query,
                headers,
                body: Vec::new(),
            };
            let length = request
                .header_value(codec::header::CONTENT_LENGTH)
                .and_then(|length| length.parse().ok())
                .unwrap_or(0);
            let mut digested = Digested::default();
            std::io::copy(&mut (&mut reader).take(length), &mut digested).expect("its body");
            let (length, digest) = digested.finish();
            let answer = Response::new(201)
                .header(codec::header::ETAG, "\"drained\"")
                .header(codec::header::CONNECTION, "keep-alive");
            net::http::write_response(&mut &stream, &answer).expect("answered");
            taken.push(Drained {
                request,
                length,
                digest,
            });
        }
    }
    taken
}

/// What one send of a Message made as it is read came to ([`sent`]).
#[derive(Debug)]
pub struct Sent {
    /// The most this process held above what it held before, while the
    /// send ran: the send's, its connection's and the far end's.
    pub held: usize,
    /// How often the Message was opened from its start.
    pub opens: usize,
    /// What the far end took.
    pub drained: Drained,
}

/// `length` made bytes ([`Made`]) handed to `send` beside the address of a
/// far end that drains one request ([`drained`]), and what came of it,
/// counted by the allocator the test program installs
/// (`xcore::held::Counted`): a test of a technology riding on HTTP that
/// sends a Message far larger than a chunk in bounded memory.
///
/// # Panics
///
/// Where `send` failed, or the far end did.
#[must_use]
pub fn sent(length: u64, send: impl FnOnce(&str, Outgoing<'_>) -> transport::Result<()>) -> Sent {
    let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
    let far_end = std::thread::spawn(move || drained(&listener, 1));
    let opens = AtomicUsize::new(0);
    let (held, done) = xcore::held::above(|| send(&address, Made::outgoing(length, &opens)));
    done.expect("sent");
    let drained = far_end.join().expect("the far end").remove(0);
    Sent {
        held,
        opens: opens.into_inner(),
        drained,
    }
}

/// A far end's `session` serving `requests` requests on `listener`, on a
/// thread of its own, each as `serve_one` serves it, and handing back the
/// session and what each request was once all are served: the far end a
/// technology riding on HTTP tests its near end against. Five technologies
/// each wrote this until 2026-12-09.
///
/// # Panics
///
/// On the serving thread, where a request is not served: the test that
/// joins it fails.
pub fn serving<S, E>(
    mut session: S,
    listener: TcpListener,
    requests: usize,
    mut serve_one: impl FnMut(&mut S, &TcpListener) -> transport::Result<E> + Send + 'static,
) -> JoinHandle<(S, Vec<E>)>
where
    S: Send + 'static,
    E: Send + 'static,
{
    std::thread::spawn(move || {
        let events = (0..requests)
            .map(|_| serve_one(&mut session, &listener).expect("each request should be served"))
            .collect();
        (session, events)
    })
}

/// A far end's admission standing in for a signing mechanism's module,
/// which a technology's tests never link (ADR-0068, amendment 2026-12-04):
/// it takes the mechanism `form` names, and admits `user` where a
/// request's `Authorization` is what `transport::stand_in::StandIn` says in
/// `form` of `secret` — the form's name, a space and the secret — so a
/// technology's tests prove its framing both ways, and the mechanism's own
/// tests what it signs ([`crate::signed`]).
#[must_use]
pub fn admitting(form: Form, user: &str, secret: &str) -> Arc<dyn Admit> {
    Arc::new(StandInGate {
        form,
        user: user.to_string(),
        said: format!("{} {secret}", form.name),
    })
}

/// [`admitting`]'s far end.
#[derive(Clone)]
struct StandInGate {
    form: Form,
    user: String,
    /// What the stand-in says of the secret.
    said: String,
}

impl Admit for StandInGate {
    fn mechanisms(&self) -> Vec<String> {
        vec![self.form.name.to_string()]
    }

    fn exchange(&self, mechanism: &str, _opening: &Opening<'_>) -> Option<Box<dyn Admitting>> {
        (mechanism == self.form.name).then(|| Box::new(self.clone()) as Box<dyn Admitting>)
    }
}

impl Admitting for StandInGate {
    fn step(&mut self, response: &[u8]) -> Answer {
        let signing = net::http::signing::read(response).ok();
        let said = signing
            .as_ref()
            .and_then(|signing| signing.request.header_value(codec::header::AUTHORIZATION));
        if said == Some(self.said.as_str()) {
            Answer::Admitted {
                user: self.user.clone(),
                last: Vec::new(),
            }
        } else {
            Answer::Refused(format!(
                "the request is not signed by {}'s secret",
                self.user
            ))
        }
    }
}

/// A service account's key file, its key drawn for the test, whose
/// authorization server is at `token_uri`.
///
/// # Panics
///
/// Where no key could be made.
#[cfg(feature = "grant")]
#[must_use]
pub fn service_account(token_uri: &str) -> String {
    let (_, pem) = jose::signing::RsaKey::drawn().expect("a key");
    serde_json::json!({
        "type": "service_account",
        "client_email": "xmip@party-x.example",
        "private_key_id": "k1",
        "private_key": pem,
        "token_uri": token_uri,
    })
    .to_string()
}

/// An authorization server on loopback that answers each request with the
/// next of the tokens it issues.
#[cfg(feature = "grant")]
#[derive(Debug)]
pub struct TokenServer {
    uri: String,
    asked: Arc<std::sync::Mutex<Vec<String>>>,
}

#[cfg(feature = "grant")]
impl TokenServer {
    /// One issuing `tokens`, each living `life` seconds, one after another.
    ///
    /// # Panics
    ///
    /// Where no port could be bound, or a request cannot be read or
    /// answered: a test's far end, failing it.
    #[must_use]
    pub fn issuing(tokens: &[&str], life: u64) -> Self {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let answers: Vec<String> = tokens
            .iter()
            .map(|token| {
                serde_json::json!({
                    "access_token": token,
                    "expires_in": life,
                    "token_type": "Bearer",
                })
                .to_string()
            })
            .collect();
        let taken = Arc::clone(&asked);
        std::thread::spawn(move || {
            for answer in answers {
                let (stream, _) = socket::accept_tcp(&listener, None).expect("accept");
                let mut reader = BufReader::new(&stream);
                let request = net::http::read_request(&mut reader).expect("read");
                let body = request.expect("a request").body;
                let body = String::from_utf8(body).expect("a form");
                xcore::lock::Locked::locked(&*taken).push(body);
                let answer = Response::new(200)
                    .header(codec::header::CONNECTION, "close")
                    .body(answer.as_bytes());
                net::http::write_response(&mut &stream, &answer).expect("answered");
            }
        });
        Self {
            uri: format!("http://{address}/token"),
            asked,
        }
    }

    /// Where it is, as a key file names it.
    #[must_use]
    pub fn uri(&self) -> &str {
        &self.uri
    }

    /// The body of each request it answered.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        xcore::lock::Locked::locked(&*self.asked).clone()
    }
}
