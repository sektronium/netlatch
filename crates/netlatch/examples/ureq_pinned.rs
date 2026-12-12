//! Hardened `ureq` client example (F-DOC-05): the README snippet as a
//! real, compilable example. Building it performs no network I/O;
//! running it resolves and POSTs/GETs the target URL given as argv[1]
//! (default `https://example.com/webhook`) through the pinned agent.
//!
//! `cargo run -p netlatch --features ureq --example ureq_pinned -- <url>`

use netlatch::{build_pinned_agent, PinPolicy, PinnedResolver};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let target = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com/webhook".to_string());
    let (url, resolver) = PinnedResolver::resolve_url(&target, PinPolicy::public_only())?;
    let agent = build_pinned_agent(resolver, Duration::from_secs(10));
    // Redirects are disabled (redirects(0)) so a 302 Location:
    // http://169.254.169.254/ cannot bypass pinning.
    let resp = agent.get(&format!("{}{}", url.origin(), url.path)).call()?;
    println!("status: {}", resp.status());
    Ok(())
}
