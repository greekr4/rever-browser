//! Access tokens of the copies: HS256 JWTs signed with one fixed key. Only the copies
//! read them and the key is public on purpose.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::http::Request;

type HmacSha256 = Hmac<Sha256>;

const KEY: &[u8] = b"scan-sites-signing-key";

/// A token that names `user` with `role` for `seconds`. A negative life gives a token
/// that is already expired.
pub fn issue(user: &str, role: &str, seconds: i64) -> String {
    let now = now();
    let header = encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = encode(
        json!({ "sub": user, "role": role, "iat": now, "exp": now + seconds })
            .to_string()
            .as_bytes(),
    );
    let signed = format!("{header}.{claims}");
    format!("{signed}.{}", encode(&sign(&signed)))
}

/// The claims of the bearer token of a request that carries a valid one.
pub fn caller(request: &Request) -> Option<Value> {
    verify(request.header("authorization")?.strip_prefix("Bearer ")?)
}

/// The claims of a token whose signature holds and that did not expire.
pub fn verify(token: &str) -> Option<Value> {
    let (signed, signature) = token.rsplit_once('.')?;
    if URL_SAFE_NO_PAD.decode(signature).ok()? != sign(signed) {
        return None;
    }
    let claims = signed.rsplit_once('.')?.1;
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
    (claims["exp"].as_i64()? > now()).then_some(claims)
}

fn sign(data: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(KEY).expect("HMAC takes a key of any length");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(headers: &str) -> Request {
        let raw = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        crate::http::parse(raw.as_bytes()).expect("a request")
    }

    fn signed_in(token: &str) -> Request {
        request(&format!("Authorization: Bearer {token}\r\n"))
    }

    #[test]
    fn a_token_names_its_caller_and_the_role() {
        let claims =
            caller(&signed_in(&issue("admin@example.test", "admin", 60))).expect("a valid token");
        assert_eq!(claims["sub"], "admin@example.test");
        assert_eq!(claims["role"], "admin");
        assert!(caller(&request("")).is_none());
    }

    #[test]
    fn an_expired_token_and_a_token_with_a_foreign_signature_have_no_caller() {
        assert!(caller(&signed_in(&issue("a@example.test", "admin", -1))).is_none());
        let (admin, editor) = (
            issue("a@example.test", "admin", 60),
            issue("b@example.test", "editor", 60),
        );
        let signature = editor.rsplit_once('.').expect("a signature").1;
        let claims = admin.rsplit_once('.').expect("the claims").0;
        assert!(caller(&signed_in(&format!("{claims}.{signature}"))).is_none());
    }
}
