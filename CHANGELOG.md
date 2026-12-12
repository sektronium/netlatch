# Changelog

All notable changes to `netlatch` will be documented in this file.

## [Unreleased]

### Sandbox corrections (2026-12-11, unpublished)

- Local sandbox tree only — not committed, pushed, or published; the
  published `0.1.0` crates do not contain these changes.
- `parse_url` fails closed on obfuscated/invalid hosts (folded spellings are
  stored recognizably or rejected, never as an ordinary hostname); error and
  `Debug` output redact userinfo/password/query/fragment.
- `PinPolicy` allow/deny CIDR+host rules (max 8 per list), DNS timeout, and
  optional cloud profile denying `168.63.129.16/32`.
- Docs calibrated: Kani harnesses expanded to assert all IANA intervals
  (20/20 IPv4, 18/18 IPv6, plus SIIT; not yet Kani-executed); Kani/Miri/`cargo-deny` are historical local runs,
  CI jobs prepared but not proven on a runner.

## [0.1.0] - 2026-12-10

### Added
- `netlatch-ip`: `#![no_std]`, zero-dependency IANA IPv4/IPv6 and CIDR SSRF classification crate with compile-time `O(1)` IPv4 LUT, lenient `inet_aton` parsing, RFC 4291 IPv4-mapped & RFC 6052 NAT64 re-evaluation, Miri verification (`16/16`), and 4 Kani/CBMC symbolic proofs.
- `netlatch`: fail-closed `http`/`https` URL parser (`parse_url`), `resolve_same_origin`, `PinPolicy::public_only()` / `allow_loopback()`, `PinnedResolver` anti-TOCTOU socket pinning (`connect_tcp`), and optional `ureq` feature (`ureq::Resolver` + `build_pinned_agent` with `redirects(0)`).
