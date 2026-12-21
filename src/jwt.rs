//! Minimal HS256 JSON Web Token implementation.
//!
//! The Panel signs short lived tokens with the node secret to grant access to
//! websockets, downloads, uploads and transfers. Only HS256 is accepted; the
//! `alg` header is always checked so that `none`/asymmetric confusion attacks
//! are impossible.
//!
//! `exp`, `nbf` and `iat` are optional here: a token without `exp` never
//! expires. Rules specific to a token kind (scope, single use, boot time,
//! revocation) are enforced by the callers.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Allowed clock skew between the Panel and the node, in seconds.
const LEEWAY: i64 = 10;

/// Token rejection reason. Messages are sent back to clients; none reveals
/// anything about the secret.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwtError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported signing algorithm {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid token signature")]
    InvalidSignature,
    #[error("token is expired")]
    Expired,
    #[error("token is not valid yet")]
    NotYetValid,
    #[error("invalid token claims: {0}")]
    Claims(String),
    #[error("token has already been used")]
    AlreadyUsed,
}

/// Registered claims (RFC 7519), decoded alongside the application claims.
/// Times are unix seconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegisteredClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
}

/// Verifies `token` with `secret` and decodes its claims.
pub fn decode<T: DeserializeOwned>(token: &str, secret: &[u8]) -> Result<(RegisteredClaims, T), JwtError> {
    let token = token.trim();
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(JwtError::Malformed);
    };
    // Padding is tolerated, although JWTs normally omit it.
    let b64 = |s: &str| URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).map_err(|_| JwtError::Malformed);

    // The header is read before the signature is checked, only to refuse any
    // other algorithm.
    let header: Header = serde_json::from_slice(&b64(h)?).map_err(|_| JwtError::Malformed)?;
    if header.alg != "HS256" {
        return Err(JwtError::UnsupportedAlgorithm(header.alg));
    }

    // The MAC covers the encoded header and payload exactly as received, and
    // `verify_slice` compares in constant time. Nothing in the payload is
    // trusted before this check.
    let sig = b64(s)?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| JwtError::InvalidSignature)?;
    mac.update(h.as_bytes());
    mac.update(b".");
    mac.update(p.as_bytes());
    mac.verify_slice(&sig).map_err(|_| JwtError::InvalidSignature)?;

    let payload = b64(p)?;
    let value: serde_json::Value = serde_json::from_slice(&payload).map_err(|e| JwtError::Claims(e.to_string()))?;
    let registered: RegisteredClaims =
        serde_json::from_value(value.clone()).map_err(|e| JwtError::Claims(e.to_string()))?;
    let now = chrono::Utc::now().timestamp();
    if let Some(exp) = registered.exp
        && now > exp + LEEWAY
    {
        return Err(JwtError::Expired);
    }
    if let Some(nbf) = registered.nbf
        && now + LEEWAY < nbf
    {
        return Err(JwtError::NotYetValid);
    }
    let claims: T = serde_json::from_value(value).map_err(|e| JwtError::Claims(e.to_string()))?;
    Ok((registered, claims))
}

/// Signs a set of claims. Mostly used by tests and tooling; the Panel is the
/// usual issuer of tokens.
#[allow(dead_code)]
pub fn encode<T: Serialize>(claims: &T, secret: &[u8]) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"));
    let mut mac = HmacSha256::new_from_slice(secret).expect("hmac accepts any key size");
    mac.update(header.as_bytes());
    mac.update(b".");
    mac.update(payload.as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{header}.{payload}.{sig}")
}

/// Consumed `unique_id`s with the expiry of their token (unix seconds). In
/// memory only, hence the boot time check on download tokens.
fn used_store() -> &'static Mutex<HashMap<String, i64>> {
    static STORE: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Marks a single use token identifier as consumed. Returns
/// `Err(AlreadyUsed)` if it was already seen.
///
/// An empty identifier is not tracked: such a token can be replayed until it
/// expires. An identifier is remembered as long as its token can still pass
/// `decode` (until `exp + LEEWAY`), or one hour when the token has no `exp`.
pub fn consume_unique_id(unique_id: &str, expires_at: Option<i64>) -> Result<(), JwtError> {
    if unique_id.is_empty() {
        return Ok(());
    }
    let now = chrono::Utc::now().timestamp();
    let mut store = used_store().lock().expect("token store poisoned");
    // Expired identifiers are only pruned once the store passes 1024 entries;
    // the store is not capped beyond that.
    if store.len() > 1024 {
        store.retain(|_, exp| *exp + LEEWAY >= now);
    }
    if store.contains_key(unique_id) {
        return Err(JwtError::AlreadyUsed);
    }
    store.insert(unique_id.to_string(), expires_at.unwrap_or(now + 3600));
    Ok(())
}

/// Returns true when a single use token identifier was already consumed, without consuming it.
pub fn unique_id_used(unique_id: &str) -> bool {
    !unique_id.is_empty() && used_store().lock().expect("token store poisoned").contains_key(unique_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct Claims {
        server_uuid: String,
        exp: i64,
    }

    #[test]
    fn roundtrip() {
        let c = Claims { server_uuid: "abc".into(), exp: chrono::Utc::now().timestamp() + 60 };
        let t = encode(&c, b"secret");
        let (reg, out): (RegisteredClaims, Claims) = decode(&t, b"secret").unwrap();
        assert_eq!(out, c);
        assert_eq!(reg.exp, Some(c.exp));
    }

    #[test]
    fn rejects_bad_signature_and_alg() {
        let c = Claims { server_uuid: "abc".into(), exp: chrono::Utc::now().timestamp() + 60 };
        let t = encode(&c, b"secret");
        assert_eq!(decode::<Claims>(&t, b"other").unwrap_err(), JwtError::InvalidSignature);
        let none = format!("{}.{}.", URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#), t.split('.').nth(1).unwrap());
        assert!(matches!(decode::<Claims>(&none, b"secret").unwrap_err(), JwtError::UnsupportedAlgorithm(_)));
    }

    #[test]
    fn rejects_expired() {
        let c = Claims { server_uuid: "abc".into(), exp: chrono::Utc::now().timestamp() - 3600 };
        let t = encode(&c, b"secret");
        assert_eq!(decode::<Claims>(&t, b"secret").unwrap_err(), JwtError::Expired);
    }

    #[test]
    fn unique_ids_are_single_use() {
        let id = uuid::Uuid::new_v4().to_string();
        assert!(consume_unique_id(&id, None).is_ok());
        assert_eq!(consume_unique_id(&id, None).unwrap_err(), JwtError::AlreadyUsed);
    }
}
