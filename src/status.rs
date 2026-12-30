//! The judgment of an answer's status: a success as it is, a failure
//! retryable where the status says come back.
//!
//! The message itself — writing a request, reading its answer — is
//! `net::http`'s; what the transport makes of a status is the transport's,
//! because retryability is a property of the transport's failure.

use net::http::Response;
use transport::error::{Result, TransportError};

/// Whether `status` is a success: 2xx.
#[must_use]
pub const fn succeeded(status: u16) -> bool {
    matches!(status, 200..=299)
}

/// `Ok` where `status` is a success; anything else as a failure in the
/// words `why` makes, retryable where the status says come back.
///
/// as2's and as4's receipts and msmq's queue each wrote this beside their
/// own words until 2026-12-09.
///
/// # Errors
/// Where the status is not 2xx.
pub fn answered(status: u16, why: impl FnOnce() -> String) -> Result<()> {
    succeeded(status).ok_or_else(|| TransportError {
        message: why(),
        retryable: retryable(status),
    })
}

/// Whether `status` says come back.
///
/// 5xx is the server's problem and may well pass on a second attempt. 4xx
/// is ours and will not — with two documented exceptions, 408 Request
/// Timeout and 429 Too Many Requests, which say in that range exactly what
/// 5xx says.
#[must_use]
pub const fn retryable(status: u16) -> bool {
    status >= 500 || status == 408 || status == 429
}

/// The text of the first element `name` in an XML answer, `Code` in what S3,
/// the AWS Query API and the Blob service refuse with; empty where there is
/// none.
#[must_use]
pub fn element(answer: &Response, name: &str) -> String {
    answer
        .text()
        .ok()
        .and_then(|xml| codec::xml::text(xml, name).ok().flatten())
        .unwrap_or_default()
}

/// The text at `pointer` (RFC 6901) in a JSON answer, `/error/message` in
/// what a Google service refuses with; empty where there is none.
#[cfg(feature = "json")]
#[must_use]
pub fn member(answer: &Response, pointer: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(&answer.body)
        .ok()
        .and_then(|body| body.pointer(pointer)?.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// The answer `status` with `body` as JSON, as a far end says one.
#[cfg(feature = "json")]
#[must_use]
pub fn json(status: u16, body: &serde_json::Value) -> Response {
    Response {
        body: body.to_string().into_bytes(),
        ..Response::new(status).header(
            codec::header::CONTENT_TYPE,
            "application/json; charset=UTF-8",
        )
    }
}

/// A 2xx answer as it is; anything else as a failure naming `service`, the
/// status and the code `code` reads from the body, retryable where the
/// status says come back or `retryable_code` says the code does.
///
/// Eight technologies each wrote the status rule beside their own body
/// reader until 2026-09-14. The rule is HTTP's and lives here; the reader
/// and the one extra code — `SlowDown`, `ServerBusy`, `Throttling` — stay
/// the technology's, which is the dialect ADR-0044 leaves in place.
///
/// # Errors
/// Where the status is not 2xx.
pub fn judge(
    service: &str,
    response: Response,
    code: impl FnOnce(&Response) -> String,
    retryable_code: impl FnOnce(&str) -> bool,
) -> Result<Response> {
    if succeeded(response.status) {
        return Ok(response);
    }
    let code = code(&response);
    let retryable = retryable(response.status) || retryable_code(&code);
    Err(TransportError {
        message: format!("{service} answered {} {code}", response.status),
        retryable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_success_is_any_two_hundred_and_the_two_client_codes_that_mean_try_again_retry() {
        assert!(!retryable(200) && !retryable(299) && !retryable(404));
        assert!(retryable(503) && retryable(408) && retryable(429));
        let code = |answer: &Response| answer.text().expect("text").to_string();
        assert_eq!(
            judge("S3", Response::new(204), code, |_| false)
                .expect("ok")
                .status,
            204
        );
        let refused = judge("S3", Response::new(403).body(b"Denied"), code, |_| false)
            .expect_err("forbidden");
        assert_eq!(refused.message, "S3 answered 403 Denied");
        assert!(!refused.retryable);
        assert!(
            judge("S3", Response::new(503), code, |_| false)
                .expect_err("server")
                .retryable
        );
        let slow = judge("S3", Response::new(400).body(b"SlowDown"), code, |c| {
            c == "SlowDown"
        })
        .expect_err("slow down");
        assert!(slow.retryable, "the technology's own code is honored");
    }

    #[test]
    fn an_answer_succeeds_on_two_hundred_and_fails_in_the_callers_words() {
        assert!(succeeded(200) && succeeded(299) && !succeeded(199) && !succeeded(300));
        assert!(answered(202, String::new).is_ok());
        let refused = answered(404, || "the Party answered 404".to_owned()).expect_err("404");
        assert_eq!(refused.message, "the Party answered 404");
        assert!(!refused.retryable);
        assert!(answered(503, String::new).expect_err("503").retryable);
    }
}
