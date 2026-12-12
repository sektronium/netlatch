# netlatch

[![CI](https://github.com/sektronium/netlatch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sektronium/netlatch/actions/workflows/ci.yml)
[![crates.io: netlatch](https://img.shields.io/crates/v/netlatch.svg?label=crates.io%20netlatch)](https://crates.io/crates/netlatch)
[![crates.io: netlatch-ip](https://img.shields.io/crates/v/netlatch-ip.svg?label=crates.io%20netlatch-ip)](https://crates.io/crates/netlatch-ip)
[![docs.rs](https://docs.rs/netlatch/badge.svg)](https://docs.rs/netlatch)
[![Release v0.1.0](https://img.shields.io/github/v/release/sektronium/netlatch?label=release)](https://github.com/sektronium/netlatch/releases/tag/v0.1.0)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![MSRV: Rust 1.88](https://img.shields.io/badge/MSRV-Rust%201.88-orange.svg)](Cargo.toml)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](Cargo.toml)

**Fail-closed SSRF protection, strict HTTP(S) URL parsing, and DNS-pinned TCP/HTTP resolution for Rust — `#![forbid(unsafe_code)]`, zero async runtime, and zero external dependencies by default.**

Extracted from [`selektron`](https://github.com/sektronium/selektron) as standalone, reusable infrastructure primitives for webhooks, crawlers, AI/MCP gateways, and outbound HTTP proxies.

> **Maturity & honest scope (`v0.1.0` — Initial Release, `2026-12-10`).**
> `netlatch` is a focused network-egress boundary library, not a full HTTP client or WAF. Kani/CBMC symbolic proofs cover part of the `#![no_std]` IPv4/IPv6 classification kernel (`netlatch-ip` only, 1/2 crates; assertions in this tree cover all 20/20 IPv4 and 18/18 IPv6 IANA intervals, though Kani has not been executed on this tree; string parsers are not covered); URL parsing and socket pinning in `netlatch` are covered by unit tests, `clippy -D warnings`, and `rustdoc -D warnings`. See [`docs/LIMITS.md`](docs/LIMITS.md) and [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md).
> **Sandbox divergence (2026-12-11, unpublished).** This tree carries local
> sandbox corrections that are **not** in the published `v0.1.0` crates.io
> release and have not been committed, pushed, or published; the commit each
> published `0.1.0` artifact was built from is not recorded in this repo.
> Sandbox fixes: `parse_url` fail-closed on obfuscated/invalid hosts (no obfuscated spelling is stored as an ordinary hostname), redacted errors, `PinPolicy` allow/deny rules. Kani/Miri/`cargo-deny` figures below are historical local runs
> (2026-12-10), not CI gates proven on a runner; any CI job prepared for
> them is likewise not proven on a runner.


---

## Workspace crates

| Crate | Profile | External dependencies | Role |
| --- | --- | --- | --- |
| [`netlatch-ip`](crates/netlatch-ip/Cargo.toml) | `#![no_std]` | **0** | Deterministic IANA IPv4/IPv6 & CIDR classification (`O(1)` IPv4 LUT), lenient `inet_aton` parsing, RFC 4291 IPv4-mapped & RFC 6052 NAT64 re-evaluation, **6 Kani/CBMC harnesses (expanded, not yet Kani-executed)** |
| [`netlatch`](crates/netlatch/Cargo.toml) | `std` (re-exports `netlatch-ip`) | **0** by default (optional `ureq`) | Strict `http`/`https` URL parser, same-origin guard, `PinnedResolver` + `PinPolicy::public_only()` (blocks CWE-367 DNS-rebinding TOCTOU), direct `connect_tcp`, optional `ureq::Resolver` + `redirects(0)` |

---

## Verification scoreboard (`2026-12-10`)

| Layer | Evidence & Command | Measured Result |
| --- | --- | --- |
| **Symbolic model checking (`netlatch-ip`)** | `cargo kani -p netlatch-ip` (6 harnesses over all $2^{32}$ IPv4 / $2^{128}$ IPv6 inputs, asserting totality/dispatch, embedded-IPv4 non-bypass, CIDR monotonicity, and non-publicness for all 20/20 IPv4 and 18/18 IPv6 IANA intervals plus SIIT (expanded in this sandbox tree; the historical verified run asserted only 11/20 and 7/18, and Kani has not been executed on the expanded harnesses)) | Historical local run: **4/4 VERIFIED** (`0` of `1,223` CBMC checks failed; `92.9s`); not a CI gate proven on a runner |
| **Memory / UB (`netlatch-ip`)** | `cargo +nightly miri test -p netlatch-ip` | Historical local run: **16/16 passed** (`exit 0`, zero UB); not CI-proven on a runner |
| **Workspace tests & docs** | `cargo test --workspace --all-features` & `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features` | Published `v0.1.0`: **22/22 passed**. This sandbox tree: **27/27** locally |
| **Compiler & lint discipline** | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `unwrap`/`expect`/`panic` denied in production |
| **Supply-chain audit** | `cargo deny check` (`all-features = true`) | Historical local run: `advisories ok, bans ok, licenses ok, sources ok`; not a CI gate proven on a runner |

---

## Quickstart

Add `netlatch` (or `netlatch-ip` alone for `#![no_std]` targets) to `Cargo.toml`:

```toml
[dependencies]
netlatch = "0.1.0"
# Or with hardened ureq integration:
# netlatch = { version = "0.1.0", features = ["ureq"] }
```

### 1. Offline IANA classification (`netlatch-ip` / `netlatch`)

```rust
use netlatch::{classify_ip_or_cidr_lenient, classify_str, is_cidr_public, parse_cidr, IpClass};

assert_eq!(classify_str("169.254.169.254").unwrap(), IpClass::Metadata);
assert_eq!(classify_str("::ffff:127.0.0.1").unwrap(), IpClass::Loopback);
assert_eq!(classify_str("64:ff9b::10.0.0.1").unwrap(), IpClass::Private);
assert_eq!(classify_str("8.8.8.8").unwrap(), IpClass::Public);

// Lenient inet_aton forms are caught too
assert_eq!(classify_ip_or_cidr_lenient("0x7f.1").unwrap(), IpClass::Loopback);

// CIDR monotonicity: public only if EVERY address in the subnet is public
assert!(!is_cidr_public(&parse_cidr("0.0.0.0/0").unwrap()));
assert!(is_cidr_public(&parse_cidr("8.8.8.0/24").unwrap()));
```

### 2. DNS-pinned TCP connect (eliminates CWE-367 DNS-rebinding TOCTOU)

`PinPolicy::public_only()` fails closed on **both** DNS hostnames (validating every A/AAAA record in dual-stack responses) and explicit IP literals:

```rust
use netlatch::{PinPolicy, PinnedResolver};
use std::time::Duration;

// Explicit IP literals are checked too — cloud metadata fails closed
assert!(PinnedResolver::resolve_url(
    "http://169.254.169.254/latest/meta-data/",
    PinPolicy::public_only(),
)
.is_err());

// Resolve once, freeze validated SocketAddrs, and connect directly without a second DNS lookup
let (_url, resolver) = PinnedResolver::resolve_url(
    "https://8.8.8.8/",
    PinPolicy::public_only(),
)
.unwrap();
assert_eq!(resolver.expected_netloc(), "8.8.8.8:443");
let _ = Duration::from_secs(5); // pass to resolver.connect_tcp(timeout)
```

### 3. Hardened `ureq` HTTP client (`features = ["ureq"]`)

The compilable version of this snippet is
[`crates/netlatch/examples/ureq_pinned.rs`](crates/netlatch/examples/ureq_pinned.rs)
(`cargo check -p netlatch --features ureq --example ureq_pinned`); it is
shown `ignore`d here only because the README is not a doctest and running
it would perform real DNS + HTTPS to the target (F-DOC-05).

```rust,ignore
use netlatch::{build_pinned_agent, PinPolicy, PinnedResolver};
use std::time::Duration;

let (url, resolver) = PinnedResolver::resolve_url(
    "https://example.com/webhook",
    PinPolicy::public_only(),
)?;
let agent = build_pinned_agent(resolver, Duration::from_secs(10));
// Redirects are disabled (redirects(0)) so a 302 Location: http://169.254.169.254/ cannot bypass pinning
let _resp = agent.get(&format!("{}{}", url.origin(), url.path)).call()?;
```

---

## Documentation map

| Document | Contents |
| --- | --- |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Threat mapping (SSRF, DNS rebinding CWE-367, URL parser differentials, redirect exfiltration, cross-origin endpoints) |
| [`docs/SCOREBOARD.md`](docs/SCOREBOARD.md) | Full Kani/CBMC harness breakdown, Miri results, and verification commands |
| [`docs/LIMITS.md`](docs/LIMITS.md) | Explicit technical limits, non-goals, and operational trade-offs |
| [`ROADMAP.md`](ROADMAP.md) | Path from `v0.1.0` to `v1.0.0` SemVer freeze |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |
| [`SECURITY.md`](SECURITY.md) | Vulnerability disclosure policy and loopback-strict lab rules |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Contributor workflow and local verification gates |
| [`NOTICE`](NOTICE) | Attribution notice |


---

<!-- ECOSYSTEM:START -->
## Ecosystem

| Component | Role | Crate / Artifact |
| --- | --- | --- |
| [`netlatch`](https://github.com/sektronium/netlatch) | SSRF defense, DNS pinning & `#![no_std]` IP/CIDR classification | [`netlatch`](https://crates.io/crates/netlatch) · [`netlatch-ip`](https://crates.io/crates/netlatch-ip) (`v0.1.0`) |
| [`jsonlatch`](https://github.com/sektronium/jsonlatch) | Strict RFC 8259 parser, zero-DOM SWAR `JsonTape` & RFC 8785 JCS | [`jsonlatch`](https://crates.io/crates/jsonlatch) (`v0.1.0`) |
| [`latticelatch`](https://github.com/sektronium/latticelatch) | Fail-closed monotonic policy lattice (`Allow < RequireApproval < Deny`) | [`latticelatch`](https://crates.io/crates/latticelatch) (`v0.1.0`) |
| [`selektron`](https://github.com/sektronium/selektron) | Policy engine, MCP governance & verification orchestrator | [GitHub Releases](https://github.com/sektronium/selektron/releases) (`v0.1.0`) |
<!-- ECOSYSTEM:END -->
---

## License & attribution

Dual-licensed under either of:

- **MIT License** ([`LICENSE-MIT`](LICENSE-MIT))
- **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE))

at your option. Copyright (c) 2026 João Víctor Oliveira Santos (`sektronium`). See [`NOTICE`](NOTICE).
