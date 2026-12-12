# netlatch v0.1.0 — Verification Scoreboard

Measured on `2026-12-10` (`Intel Core i5-1145G7 @ 2.60GHz`, WSL2 Linux `6.6.87`,
Rust `1.100.0`, `Kani 0.68.0` / `CBMC 6.11.0`) on the published `v0.1.0`
baseline. Historical local runs — not CI gates proven on a runner. This
sandbox tree (2026-12-11, unpublished) has a 27/27 local workspace suite and
corrections the published crates do not contain. The historical Kani run asserted a subset of IANA intervals (11/20 IPv4,
7/18 IPv6); this tree's harnesses assert 20/20 and 18/18 plus SIIT but
Kani has not been executed on them.

## 1. Symbolic Model Checking (`cargo kani -p netlatch-ip`)

| Harness | Domain covered | CBMC assertions | Result | Time |
| --- | --- | ---: | --- | ---: |
| `kani_proofs::prove_ipv4_totality_and_iana_boundaries` | All $2^{32}$ IPv4 addresses | `0` of `284` failed | **VERIFIED** | `5.56s` |
| `kani_proofs::prove_ipv6_totality_and_iana_boundaries` | All $2^{128}$ IPv6 addresses | `0` of `269` failed | **VERIFIED** | `35.45s` |
| `kani_proofs::prove_embedded_ipv4_non_bypass_in_ipv6` | All $2^{32}$ IPv4 wrapped in `::ffff:0:0/96` and `64:ff9b::/96` | `0` of `252` failed | **VERIFIED** | `13.24s` |
| `kani_proofs::prove_cidr_public_monotonicity` | All `(addr, prefix_len, member)` tuples in IPv4 (`0..=32`) and IPv6 (`0..=128`) | `0` of `418` failed | **VERIFIED** | `38.62s` |

## 2. Undefined Behavior & Static Gates

- **Miri (`cargo +nightly miri test -p netlatch-ip`):** `16/16` passed (`exit 0`, zero UB).
- **Test suite (`cargo test --workspace --all-features`):** `22/22` passed at measurement time (`16` in `netlatch-ip`, `5` in `netlatch`, `1` doctest); `27/27` in this sandbox tree.
- **Supply-chain (`cargo deny check` with `all-features = true`):** `advisories ok, bans ok, licenses ok, sources ok`.
- **Linting:** `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `clippy::{unwrap_used, expect_used, panic} = "deny"`, `RUSTDOCFLAGS="-D warnings"`.
