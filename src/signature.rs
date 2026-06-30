//! Payload authentication. The `Verifier` trait is the extension seam: a provider that signs
//! differently is a new `impl Verifier` with no change to the handler (Dependency Inversion /
//! Open-Closed). Two impls ship: plain HMAC-SHA256, and a Stripe-style timestamped variant
//! that also rejects replays.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Stripe-style: header is `t=<unix>,v1=<hex>`. Rejects timestamps outside `tolerance`
/// (stops replay once the dedup TTL has expired) and verifies HMAC-SHA256 over the signed
/// payload `"{t}.{body}"`.
pub struct StripeStyleVerifier {
    secret: Vec<u8>,
    tolerance: Duration,
}

impl StripeStyleVerifier {
    pub fn new(secret: Vec<u8>, tolerance: Duration) -> Self {
        Self { secret, tolerance }
    }
}

impl Verifier for StripeStyleVerifier {
    fn verify(&self, body: &[u8], header: &str) -> bool {
        let mut t: Option<u64> = None;
        let mut v1: Option<&str> = None;
        for part in header.split(',') {
            let Some((k, val)) = part.split_once('=') else {
                continue;
            };
            match k.trim() {
                "t" => t = val.trim().parse().ok(),
                "v1" => v1 = Some(val.trim()),
                _ => {}
            }
        }
        let (Some(t), Some(v1)) = (t, v1) else {
            return false;
        };

        // reject stale or far-future timestamps (replay window)
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now.abs_diff(t) > self.tolerance.as_secs() {
            return false;
        }

        let Ok(sig) = hex::decode(v1) else {
            return false;
        };
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("hmac accepts any key length");
        mac.update(t.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        mac.verify_slice(&sig).is_ok()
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

    fn stripe_sign(secret: &[u8], t: u64, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(t.to_string().as_bytes());
        mac.update(b".");
        mac.update(body);
        format!("t={t},v1={}", hex::encode(mac.finalize().into_bytes()))
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn stripe_accepts_fresh_and_rejects_replay_or_tamper() {
        let v = StripeStyleVerifier::new(b"whsec".to_vec(), Duration::from_secs(300));
        let body = br#"{"id":"evt_1"}"#;

        // fresh, correctly signed
        assert!(v.verify(body, &stripe_sign(b"whsec", now(), body)));

        // stale timestamp (older than tolerance) — captured-then-replayed
        assert!(!v.verify(body, &stripe_sign(b"whsec", now() - 600, body)));

        // right timestamp, tampered body
        let good = stripe_sign(b"whsec", now(), body);
        assert!(!v.verify(br#"{"id":"evt_2"}"#, &good));

        // wrong key, malformed header
        assert!(
            !StripeStyleVerifier::new(b"other".to_vec(), Duration::from_secs(300))
                .verify(body, &stripe_sign(b"whsec", now(), body))
        );
        assert!(!v.verify(body, "garbage"));
    }
}
