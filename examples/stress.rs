//! Self-contained load harness — no host tools (hey/wrk) needed.
//!
//!   WEBHOOK_SECRET=topsecret cargo run --release --example stress
//!
//! Env knobs: STRESS_URL (default http://localhost:8080/webhook),
//! STRESS_N (total requests, default 20000), STRESS_CONCURRENCY (default 64).
//! Each request carries a unique id so dedup doesn't collapse the load.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::Mutex;

#[tokio::main]
async fn main() {
    let url = env_or("STRESS_URL", "http://localhost:8080/webhook");
    let secret = std::env::var("WEBHOOK_SECRET").expect("WEBHOOK_SECRET must be set");
    let total: u64 = env_or("STRESS_N", "20000").parse().expect("STRESS_N");
    let concurrency: u64 = env_or("STRESS_CONCURRENCY", "64")
        .parse()
        .expect("STRESS_CONCURRENCY");

    let client = reqwest::Client::new();
    let secret = Arc::new(secret.into_bytes());
    let next = Arc::new(AtomicU64::new(0));
    let codes: Arc<Mutex<BTreeMap<u16, u64>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let errors = Arc::new(AtomicU64::new(0));

    println!("firing {total} requests @ concurrency {concurrency} -> {url}");
    let start = Instant::now();

    let mut workers = Vec::new();
    for _ in 0..concurrency {
        let (client, secret, next, codes, errors, url) = (
            client.clone(),
            secret.clone(),
            next.clone(),
            codes.clone(),
            errors.clone(),
            url.clone(),
        );
        workers.push(tokio::spawn(async move {
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                let body = format!(r#"{{"id":"stress-{i}"}}"#).into_bytes();
                let sig = sign(&secret, &body);
                match client
                    .post(&url)
                    .header("x-signature", sig)
                    .body(body)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        *codes
                            .lock()
                            .await
                            .entry(resp.status().as_u16())
                            .or_insert(0) += 1;
                    }
                    Err(_) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for w in workers {
        w.await.unwrap();
    }

    let elapsed = start.elapsed();
    let rps = total as f64 / elapsed.as_secs_f64();
    println!("\ndone in {elapsed:.2?}  ({rps:.0} req/s)");
    println!("status histogram:");
    for (code, n) in codes.lock().await.iter() {
        println!("  {code}: {n}");
    }
    let errs = errors.load(Ordering::Relaxed);
    if errs > 0 {
        println!("  transport errors: {errs}");
    }
}

fn sign(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}
