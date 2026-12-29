//! A bearer token in `Authorization` (RFC 6750 section 2.1), said once for
//! both ends of a technology riding on HTTP: a near end built with its token
//! rather than handed an identity presents it, and the far end it tests
//! against checks it, so the pair agree in one place. Each Google
//! technology wrote both until 2026-12-09.

use net::http::Request;

/// The scheme a bearer token is presented under.
pub const SCHEME: &str = "Bearer";

/// The `Authorization` that presents `token`: `Bearer <token>`.
#[must_use]
pub fn authorization(token: &str) -> String {
    format!("{SCHEME} {token}")
}

/// Whether `request` presents `token` in its `Authorization`, compared in
/// constant time, so how long the comparison takes does not tell how much
/// of a guess was right.
#[must_use]
pub fn presented(request: &Request, token: &str) -> bool {
    let presented = request
        .header_value(codec::header::AUTHORIZATION)
        .unwrap_or_default();
    codec::constant_time::equal(presented.as_bytes(), authorization(token).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_presented_as_a_bearer_and_only_that_token_is_taken() {
        assert_eq!(authorization("ya29.token"), "Bearer ya29.token");
        let request =
            Request::new("GET", "/").header(codec::header::AUTHORIZATION, "Bearer ya29.token");
        assert!(presented(&request, "ya29.token"));
        assert!(!presented(&request, "ya29.other"));
        assert!(!presented(&Request::new("GET", "/"), "ya29.token"));
        let basic =
            Request::new("GET", "/").header(codec::header::AUTHORIZATION, "Basic ya29.token");
        assert!(!presented(&basic, "ya29.token"));
    }
}
