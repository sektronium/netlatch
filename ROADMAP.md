# netlatch Roadmap (`v0.1.0` -> `v1.0.0`)

## `v0.1.0` (Current — `2026-12-10`)
- `netlatch-ip` (`#![no_std]`, 0 external deps) with 4 Kani/CBMC symbolic proofs and Miri verification.
- `netlatch` (`std`, 0 external deps by default, optional `ureq` feature) with strict `parse_url`, `resolve_same_origin`, `PinPolicy`, `PinnedResolver`, and `connect_tcp`.

## `v0.2.x` (Pre-1.0 Hardening)
- Optional `serde` feature on `netlatch-ip` (`IpClass`, `Cidr`).
- Standalone `fuzz/` targets (`cargo-fuzz`) for `parse_ip_lenient`, `parse_cidr`, and `parse_url`.
- Optional `std::net::SocketAddr` connector trait for custom HTTP stacks beyond `ureq`.

## `v1.0.0` (SemVer Freeze)
- Lock public types, error variants (`#[non_exhaustive]`), and `PinPolicy` semantics under `cargo-semver-checks`.
