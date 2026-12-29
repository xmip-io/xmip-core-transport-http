use super::*;
use crate::fixture::{TokenServer, service_account};
use jose::jwt::Token;
use std::sync::atomic::{AtomicUsize, Ordering};
use transport::secured;
use xcore::clock::Stepped;

const SCOPE: &str = "https://service.example/scope";
const SECRET: &str = "party-x.account";
/// The form a Location's own secret goes out in.
const FORMS: &[transport::Form] = &[transport::Form::new(Frame::Authorization, bearer::SCHEME)];

/// A Location's grants, its secret `held`, on a clock the test steps.
struct Near {
    grants: Grants,
    secrets: Arc<secured::Kept>,
    connections: Connections,
}

impl Near {
    fn holding(held: &str, clock: &Arc<Stepped>) -> Self {
        let secrets = Arc::new(secured::Kept::default());
        secrets.set(SECRET, SecretKind::Password, held);
        let clock: Arc<dyn xcore::Clock> = Arc::<Stepped>::clone(clock) as Arc<dyn xcore::Clock>;
        Self {
            grants: Grants::new(SCOPE),
            secrets,
            connections: Connections::new().timed_by(&clock),
        }
    }

    fn authorization(&self) -> Authorization {
        let presenting = self.secrets.presenting_in(SECRET, FORMS);
        let reach = Reach {
            connections: self.connections.clone(),
            timeout: Some(Duration::from_secs(2)),
        };
        self.grants
            .authorization(
                Some(&presenting),
                "",
                &Channel::protected(),
                reach,
                "a technology",
            )
            .expect("read")
    }

    /// What one request presents, the service answering it `status`.
    fn presents(&self, status: u16) -> Vec<String> {
        let mut presented = Vec::new();
        self.authorization()
            .exchange(Request::new("GET", "/"), |request| {
                assert_eq!(request.headers.len(), 1, "one Authorization");
                let said = request.header_value(codec::header::AUTHORIZATION);
                presented.push(said.unwrap_or_default().to_string());
                Ok(Response::new(status))
            })
            .expect("a token");
        presented
    }
}

#[test]
fn a_key_is_exchanged_once_and_again_near_its_tokens_end() {
    let server = TokenServer::issuing(&["t1", "t2"], 3600);
    let clock = Arc::new(Stepped::at(nanos(Duration::from_hours(500_000))));
    let near = Near::holding(&service_account(server.uri()), &clock);
    assert_eq!(near.presents(200), ["Bearer t1"]);
    clock.pass(Duration::from_secs(3539));
    assert_eq!(near.presents(200), ["Bearer t1"], "not near its end");
    clock.pass(Duration::from_secs(1));
    assert_eq!(near.presents(200), ["Bearer t2"], "a minute from its end");

    let asked = server.asked();
    assert_eq!(asked.len(), 2);
    let pairs = codec::percent::decode_form_pairs(&asked[0]);
    assert_eq!(pairs[0], ("grant_type".to_string(), GRANT.to_string()));
    let claims = Token::read(&pairs[1].1).expect("a JWT");
    assert_eq!(claims.issuer(), Some("xmip@party-x.example"));
    assert_eq!(claims.claim("scope"), Some(SCOPE));
    assert_eq!(claims.issued_at(), Some(1_800_000_000));
    assert_eq!(claims.expiry(), Some(1_800_003_600));
}

#[test]
fn a_token_the_service_refuses_is_renewed_and_the_request_goes_once_more() {
    let server = TokenServer::issuing(&["t1", "t2"], 3600);
    let clock = Arc::new(Stepped::at(0));
    let near = Near::holding(&service_account(server.uri()), &clock);
    assert_eq!(near.presents(401), ["Bearer t1", "Bearer t2"]);
    assert_eq!(near.presents(200), ["Bearer t2"], "the renewed one is kept");
    assert_eq!(server.asked().len(), 2);
}

#[test]
fn another_key_set_in_the_secret_has_a_token_of_its_own() {
    let server = TokenServer::issuing(&["t1", "t2"], 3600);
    let clock = Arc::new(Stepped::at(0));
    let near = Near::holding(&service_account(server.uri()), &clock);
    assert_eq!(near.presents(200), ["Bearer t1"]);
    let other = service_account(server.uri());
    near.secrets.set(SECRET, SecretKind::Password, &other);
    assert_eq!(near.presents(200), ["Bearer t2"]);
}

#[test]
fn requests_together_have_one_token() {
    let server = TokenServer::issuing(&["t1"], 3600);
    let clock = Arc::new(Stepped::at(0));
    let near = Near::holding(&service_account(server.uri()), &clock);
    let made = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                assert_eq!(near.presents(200), ["Bearer t1"]);
                made.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    assert_eq!(made.load(Ordering::Relaxed), 8);
    assert_eq!(server.asked().len(), 1);
}

#[test]
fn a_secret_that_is_a_token_is_presented_as_it_is_and_never_renewed() {
    let clock = Arc::new(Stepped::at(0));
    let near = Near::holding("ya29.token", &clock);
    assert_eq!(near.presents(401), ["Bearer ya29.token"]);
}

#[test]
fn a_file_that_is_no_service_accounts_key_is_refused_without_being_said() {
    let clear = service_account("http://tokens.example/token");
    for (file, why) in [
        ("{not json", "names no type"),
        (r#"{"type":"authorized_user"}"#, "not service_account"),
        (r#"{"type":"service_account"}"#, "names no token_uri"),
        (clear.as_str(), "not https"),
        (
            r#"{"type":"service_account","token_uri":"https://t.example","private_key":"drawn"}"#,
            "not an RSA key",
        ),
    ] {
        let refused = Account::read(file).err().expect("no key file");
        assert!(refused.message.contains(why), "{refused}");
        assert!(!refused.retryable && !refused.message.contains("drawn"));
    }
}

#[test]
fn an_answer_without_a_token_a_header_carries_is_refused_and_its_error_is_said() {
    for body in [
        &b"no json"[..],
        br#"{"access_token":"t"}"#,
        br#"{"access_token":"","expires_in":1}"#,
        br#"{"access_token":"t\r\nX: 1","expires_in":1}"#,
    ] {
        let refused = granted(body).expect_err("no token");
        assert!(refused.message.contains("no access_token"), "{refused}");
    }
    let said = Response::new(400).body(br#"{"error":"invalid_grant","error_description":"old"}"#);
    assert_eq!(reason(&said), "invalid_grant: old");
}

#[test]
fn a_token_goes_to_no_service_in_the_clear_but_one_on_this_machine() {
    let to = |endpoint: &str, said: &str| {
        let endpoint = Endpoint::parse(endpoint).expect("an endpoint");
        Authorization::from(said).to(&endpoint).map(drop)
    };
    let token = bearer::authorization("ya29.drawn");
    let refused = to("http://service.example", &token).expect_err("in the clear");
    assert!(!refused.retryable, "{refused}");
    assert!(refused.message.contains("service.example"), "{refused}");
    assert!(!refused.message.contains("drawn"), "{refused}");
    to("https://service.example", &token).expect("in TLS");
    to("http://127.0.0.1:8085", &token).expect("a stand-in here");
    to("http://service.example", &bearer::authorization("")).expect("no token");

    let clock = Arc::new(Stepped::at(0));
    let near = Near::holding(&service_account("https://token.example/token"), &clock);
    let service = Endpoint::parse("http://service.example").expect("an endpoint");
    near.authorization()
        .to(&service)
        .expect_err("a token had for a key is no less one");
}
