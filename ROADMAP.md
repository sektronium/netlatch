# netlatch Roadmap (`v0.1.0` -> `v1.0.0`)

## `v0.1.0` (Current — `2026-12-10`)
- `netlatch-ip` (`#![no_std]`, 0 external deps; 1/2 crates `no_std`) with 6 Kani/CBMC harnesses (all 20/20+18/18 IANA intervals asserted in this tree; Kani not yet executed on them) and a historical local Miri run — neither is a CI gate proven on a runner. Sandbox corrections (2026-12-11) are unpublished; the published `v0.1.0` does not contain them.
- `netlatch` (`std`, 0 external deps by default, optional `ureq` feature) with strict `parse_url`, `resolve_same_origin`, `PinPolicy`, `PinnedResolver`, and `connect_tcp`.

## `v0.2.x` (Pre-1.0 Hardening)
- Optional `serde` feature on `netlatch-ip` (`IpClass`, `Cidr`).
- Standalone `fuzz/` targets (`cargo-fuzz`) for `parse_ip_lenient`, `parse_cidr`, and `parse_url`.
- Optional `std::net::SocketAddr` connector trait for custom HTTP stacks beyond `ureq`.

## `v1.0.0` (SemVer Freeze)
- Lock public types and `PinPolicy` semantics under `cargo-semver-checks`. Partially in place already (F-DOC-06): `#[non_exhaustive]` is present on the error/class enums (`netlatch/src/error.rs`, `netlatch-ip/src/lib.rs`), and a PR-only `cargo-semver-checks` CI job was prepared in the Fase 5 sandbox tree (`.github/workflows/ci.yml`) — prepared, not proven on a runner, and no baseline is locked yet.
