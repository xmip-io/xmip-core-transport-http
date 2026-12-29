//! A bearer token had from an authorization server for a service account's
//! key, and renewed on use (RFC 7523): what a technology riding on HTTP
//! presents where its secret holds the key rather than a token.
//!
//! The secret is the key file as the service hands it out: a JSON object of
//! `type` `service_account` naming the account (`client_email`), its RSA
//! private key (`private_key`) and the server that exchanges what the key
//! signs for a token (`token_uri`). A secret that is anything else is the
//! token itself, presented as it is held ([`Grants::authorization`]).
//!
//! **Renewed on use, never by a timer.** A token is kept until it is near
//! its end; the request that finds it so has another first, and one the
//! service refuses with `401` has another and goes once more
//! ([`Authorization::exchange`]). Requests that find it so together wait
//! for the one exchange. Another key set in the secret has a token of its
//! own at the next request.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use jose::jws::sign_compact;
use jose::signing::RsaKey;
use net::Endpoint;
use net::http::{Request, Response};
use serde_json::{Value, json};
use transport::error::{Result, TransportError, protocol_error};
use transport::{Channel, Frame, Presenting};
use xcore::SecretKind;
use xcore::clock::nanos;
use xcore::lock::Locked;

use crate::bearer;
use crate::endpoint::{Connections, Offer, channel, guarded};
use crate::status;

/// The grant a signed assertion is exchanged under (RFC 7523 section 2.1).
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
/// How long an assertion holds, in seconds: the most Google takes.
const ASSERTED: i64 = 3600;
/// How long before its end a token is renewed, or a tenth of its life
/// where that is shorter.
const NEAR: Duration = Duration::from_mins(1);
/// The answer to a request whose token is not taken.
const UNAUTHORIZED: u16 = 401;

/// The tokens had for a Location's service account, shared by every clone
/// of its transport and every client it makes.
#[derive(Clone)]
pub struct Grants {
    /// What a token is asked for: the service's scope.
    scope: &'static str,
    kept: Arc<Mutex<Option<Kept>>>,
}

/// A token kept, and what it was had for.
struct Kept {
    /// The SHA-256 of the key it was had for.
    key: [u8; 32],
    authorization: String,
    /// When it is near its end, on the monotonic clock.
    renewed_at: i128,
}

/// The tokens are secrets, so never shown.
impl fmt::Debug for Grants {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Grants")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// How a client reaches the authorization server: on its Location's
/// connections, each wait bounded by its timeout.
#[derive(Clone, Debug)]
pub struct Reach {
    pub connections: Connections,
    pub timeout: Option<Duration>,
}

impl Grants {
    /// None had yet; each is asked for `scope`.
    #[must_use]
    pub fn new(scope: &'static str) -> Self {
        Self {
            scope,
            kept: Arc::default(),
        }
    }

    /// What a request presents in `Authorization`, read now: a token had
    /// for the service account's key the bearer identity of `presenting`
    /// holds, what that identity's presenter says of any other secret, or
    /// `token` where none is handed.
    ///
    /// # Errors
    ///
    /// Where the secret is not set, cannot be read or is no password, or
    /// its presenter refuses it.
    pub fn authorization(
        &self,
        presenting: Option<&Presenting>,
        token: &str,
        channel: &Channel,
        reach: Reach,
        technology: &str,
    ) -> Result<Authorization> {
        let framed = presenting.and_then(|held| held.framed(Frame::Authorization));
        if let Some((held, form)) = framed
            && form.name == bearer::SCHEME
        {
            let secret = held.text(SecretKind::Password, technology)?;
            if secret.trim_start().starts_with('{') {
                return Ok(Authorization(Held::Granted(Granted {
                    key: secret,
                    grants: self.clone(),
                    reach,
                })));
            }
        }
        let said = transport::presenting::said_in(
            presenting,
            Frame::Authorization,
            "",
            channel,
            technology,
        )?;
        Ok(Authorization(Held::Said(
            said.unwrap_or_else(|| bearer::authorization(token)),
        )))
    }
}

/// What a client's requests present in `Authorization`.
#[derive(Clone)]
pub struct Authorization(Held);

#[derive(Clone)]
enum Held {
    /// As its presenter said it.
    Said(String),
    /// A token had for a service account's key, and renewed.
    Granted(Granted),
}

#[derive(Clone)]
struct Granted {
    key: String,
    grants: Grants,
    reach: Reach,
}

/// It is a secret, so never shown.
impl fmt::Debug for Authorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authorization").finish_non_exhaustive()
    }
}

impl From<&str> for Authorization {
    fn from(said: &str) -> Self {
        Self(Held::Said(said.to_string()))
    }
}

impl From<&String> for Authorization {
    fn from(said: &String) -> Self {
        Self::from(said.as_str())
    }
}

impl Authorization {
    /// This, for requests to `endpoint`: what a client of a service holds
    /// its token to before it says it.
    ///
    /// # Errors
    ///
    /// Permanent, never saying the token, where it carries one and the
    /// channel to `endpoint` is clear ([`crate::endpoint::channel`]).
    pub fn to(self, endpoint: &Endpoint) -> Result<Self> {
        let bears = match &self.0 {
            Held::Said(said) => said
                .split_once(' ')
                .is_some_and(|(_, credentials)| !credentials.is_empty()),
            Held::Granted(_) => true,
        };
        if bears {
            guarded(endpoint, "a bearer token (RFC 6750 section 5.3)")?;
        }
        Ok(self)
    }

    /// The answer `attempt` has to `request`, this its `Authorization`;
    /// attempted once more, with a new token, where a token had for a
    /// service account's key is answered `401`.
    ///
    /// # Errors
    ///
    /// Where no token could be had, or `attempt` fails.
    pub fn exchange(
        &self,
        mut request: Request,
        mut attempt: impl FnMut(&Request) -> Result<Response>,
    ) -> Result<Response> {
        let others = request.headers.len();
        let mut presenting = |said: &str| {
            request.headers.truncate(others);
            let header = (codec::header::AUTHORIZATION.to_string(), said.to_string());
            request.headers.push(header);
            attempt(&request)
        };
        let granted = match &self.0 {
            Held::Said(said) => return presenting(said),
            Held::Granted(granted) => granted,
        };
        let first = granted.presented(None)?;
        let answer = presenting(&first)?;
        if answer.status != UNAUTHORIZED {
            return Ok(answer);
        }
        presenting(&granted.presented(Some(&first))?)
    }
}

impl Granted {
    /// The `Authorization` of the token kept for this key, or of a new one
    /// where none is, it is near its end, or it is `refused`. The lock is
    /// held through the exchange, so one is had for all who wait.
    fn presented(&self, refused: Option<&str>) -> Result<String> {
        let clock = self.reach.connections.clock();
        let key = codec::digest::sha256(self.key.as_bytes());
        let mut kept = self.grants.kept.locked();
        if let Some(held) = kept.as_ref()
            && held.key == key
            && clock.monotonic_nanos() < held.renewed_at
            && refused != Some(held.authorization.as_str())
        {
            return Ok(held.authorization.clone());
        }
        // Read before the request, so the token's life is counted from no
        // later than the server counts it.
        let asked = clock.monotonic_nanos();
        let account = Account::read(&self.key)?;
        let (token, life) = self.exchanged(&account, clock.unix_seconds())?;
        let authorization = bearer::authorization(&token);
        let near = NEAR.min(life.checked_div(10).unwrap_or_default());
        *kept = Some(Kept {
            key,
            authorization: authorization.clone(),
            renewed_at: asked.saturating_add(nanos(life.saturating_sub(near))),
        });
        drop(kept);
        Ok(authorization)
    }

    /// A token for `account`, and how long it lives.
    fn exchanged(&self, account: &Account, now: i64) -> Result<(String, Duration)> {
        let assertion = account.assertion(self.grants.scope, now)?;
        let body = codec::percent::encode_pairs(&[
            ("grant_type", GRANT),
            ("assertion", assertion.as_str()),
        ]);
        let server = &account.server;
        let request = Request {
            body: body.into_bytes(),
            ..Request::new("POST", server.path())
                .header(codec::header::HOST, &server.authority())
                .header(codec::header::ACCEPT, codec::mime::JSON)
                .header(codec::header::CONTENT_TYPE, codec::mime::FORM)
        };
        let Reach {
            connections,
            timeout,
        } = &self.reach;
        let answer = connections.exchange(server, *timeout, Offer::Http11, &request)?;
        let answer = status::judge("the token endpoint", answer, reason, |_| false)?;
        granted(&answer.body)
    }
}

/// The token an authorization server answered with, and its life
/// (RFC 6749 section 5.1).
fn granted(body: &[u8]) -> Result<(String, Duration)> {
    // The parser's words may quote the answer, which holds the token.
    let answer: Value = serde_json::from_slice(body).unwrap_or_default();
    let token = answer
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()));
    let life = answer.get("expires_in").and_then(Value::as_u64);
    match (token, life) {
        (Some(token), Some(life)) => Ok((token.to_string(), Duration::from_secs(life))),
        _ => Err(protocol_error(
            "the token endpoint answered with no access_token and expires_in",
        )),
    }
}

/// The error an authorization server answered with, in its words
/// (RFC 6749 section 5.2).
fn reason(answer: &Response) -> String {
    let answer: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let said = ["error", "error_description"].map(|name| answer.get(name).and_then(Value::as_str));
    said.into_iter().flatten().collect::<Vec<_>>().join(": ")
}

/// A service account as its key file names it.
struct Account {
    name: String,
    /// Which of the account's keys it is, where the file says.
    key_id: Option<String>,
    key: RsaKey,
    /// The authorization server, as the file writes it and as reached.
    audience: String,
    server: Endpoint,
}

impl Account {
    /// The account `file` names.
    ///
    /// # Errors
    ///
    /// Permanent, never repeating the file, where it is no service
    /// account's key, or its server would be reached in the clear off this
    /// machine: the token comes back on that connection.
    fn read(file: &str) -> Result<Self> {
        let refused = |why: &str| {
            TransportError::permanent(format!(
                "the secret is no service account's key file: {why}"
            ))
        };
        let file: Value = serde_json::from_str(file).unwrap_or_default();
        let member = |name: &str| {
            file.get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| refused(&format!("it names no {name}")))
        };
        if member("type")? != "service_account" {
            return Err(refused("its type is not service_account"));
        }
        let audience = member("token_uri")?;
        let server = Endpoint::parse(audience).map_err(|why| refused(&why.to_string()))?;
        if !channel(&server).keeps_a_secret() {
            return Err(refused("its token_uri is not https"));
        }
        let key = RsaKey::from_pem(member("private_key")?).map_err(|why| refused(&why.message))?;
        Ok(Self {
            name: member("client_email")?.to_string(),
            key_id: member("private_key_id").ok().map(str::to_string),
            key,
            audience: audience.to_string(),
            server,
        })
    }

    /// What the account signs to ask for a token of `scope` at `now`: a JWT
    /// it issues to the authorization server (RFC 7523 section 3).
    fn assertion(&self, scope: &str, now: i64) -> Result<String> {
        let mut header = serde_json::Map::new();
        header.insert("typ".to_string(), json!("JWT"));
        if let Some(id) = &self.key_id {
            header.insert("kid".to_string(), json!(id));
        }
        let claims = json!({
            "iss": self.name,
            "scope": scope,
            "aud": self.audience,
            "iat": now,
            "exp": now.saturating_add(ASSERTED),
        });
        sign_compact(header, claims.to_string().as_bytes(), &self.key)
            .map_err(|why| TransportError::permanent(why.message))
    }
}

#[cfg(test)]
mod tests;
