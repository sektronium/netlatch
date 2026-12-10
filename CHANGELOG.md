# Changelog

All notable changes to `netlatch` will be documented in this file.

## [0.1.0] - 2026-12-10

### Added
- `netlatch-ip`: `#![no_std]`, zero-dependency IANA IPv4/IPv6 and CIDR SSRF classification crate with compile-time `O(1)` IPv4 LUT, lenient `inet_aton` parsing, RFC 4291 IPv4-mapped & RFC 6052 NAT64 re-evaluation, Miri verification (`16/16`), and 4 Kani/CBMC symbolic proofs.
- `netlatch`: fail-closed `http`/`https` URL parser (`parse_url`), `resolve_same_origin`, `PinPolicy::public_only()` / `allow_loopback()`, `PinnedResolver` anti-TOCTOU socket pinning (`connect_tcp`), and optional `ureq` feature (`ureq::Resolver` + `build_pinned_agent` with `redirects(0)`).
