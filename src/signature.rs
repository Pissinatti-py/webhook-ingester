//! Payload authentication. The `Verifier` trait is the extension seam: today only
//! HMAC-SHA256 exists, but a provider that signs differently (e.g. Ed25519) is a new
//! `impl Verifier` with no change to the handler. (Dependency Inversion / Open-Closed.)

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Verifies that a request body was signed with the shared secret.
pub trait Verifier: Send + Sync {
    /// `header` is the raw signature header value as sent by the provider.
    fn verify(&self, body: &[u8], header: &str) -> bool;
}

/// HMAC-SHA256 over the raw body, hex-encoded, with an optional `sha256=` prefix
/// (GitHub's `x-hub-signature-256` style).
pub struct HmacSha256Verifier {
    secret: Vec<u8>,
}

impl HmacSha256Verifier {
    pub fn new(secret: Vec<u8>) -> Self {
        Self { secret }
    }
}

impl Verifier for HmacSha256Verifier {
    fn verify(&self, body: &[u8], header: &str) -> bool {
        let hexsig = header.strip_prefix("sha256=").unwrap_or(header);
        let Ok(sig) = hex::decode(hexsig) else {
            return false;
        };
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("hmac accepts any key length");
        mac.update(body);
        mac.verify_slice(&sig).is_ok() // constant-time compare
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &[u8], body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn accepts_valid_signature() {
        let v = HmacSha256Verifier::new(b"topsecret".to_vec());
        let body = br#"{"id":"evt_1"}"#;
        let sig = sign(b"topsecret", body);
        assert!(v.verify(body, &sig));
        // also accepts the bare hex form (no prefix)
        let bare = sig.strip_prefix("sha256=").unwrap();
        assert!(v.verify(body, bare));
    }

    #[test]
    fn rejects_tampering() {
        let v = HmacSha256Verifier::new(b"topsecret".to_vec());
        let good = sign(b"topsecret", b"{}");
        assert!(!v.verify(b"{} ", &good)); // body changed
        assert!(!HmacSha256Verifier::new(b"wrongkey".to_vec()).verify(b"{}", &good)); // key changed
        assert!(!v.verify(b"{}", "not-hex")); // garbage header
        assert!(!v.verify(b"{}", "")); // missing header
    }
}
