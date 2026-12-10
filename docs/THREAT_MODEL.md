# netlatch v0.1.0 — Lightweight Threat Model

Mapping between network-egress threats, controls in `netlatch-ip` / `netlatch`,
and verifying proofs or tests. Companion to [`docs/LIMITS.md`](LIMITS.md).

| ID | Threat & Attack Surface | Control | Verification |
| --- | --- | --- | --- |
| NL-01 | SSRF to RFC 1918, loopback, link-local, CGNAT (`100.64.0.0/10`), cloud metadata (`169.254.169.254`), multicast, reserved, or documentation ranges | `netlatch_ip::{classify_v4, classify_v6, classify}` (`O(1)` IPv4 LUT + bitwise IPv6 masks) | Kani proofs `prove_ipv4_totality_and_iana_boundaries` ($2^{32}$) & `prove_ipv6_totality_and_iana_boundaries` ($2^{128}$) |
| NL-02 | Dual-stack / transition tunneling bypass via IPv4-mapped (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) | `classify_v6` extracts embedded IPv4 and re-evaluates via `classify_v4` | Kani proof `prove_embedded_ipv4_non_bypass_in_ipv6` ($2^{32}$) |
| NL-03 | Broad CIDR allowlist (`0.0.0.0/0`, `169.0.0.0/8`) masking internal/metadata subranges | `classify_cidr` range intersection against all special-purpose ranges | Kani proof `prove_cidr_public_monotonicity` (all prefixes `0..=32` / `0..=128`) |
| NL-04 | Non-canonical `inet_aton` IPv4 representations (`127.1`, `0x7f.1`, octal `017700000001`) | `parse_ip_lenient` + `PinnedResolver::resolve` checks both strict `IpAddr` and `parse_ip_lenient` | `netlatch_ip` unit tests + `public_only_blocks_metadata_private_and_lenient_loopback_literals` |
| NL-05 | DNS rebinding TOCTOU (CWE-367) between SSRF validation and TCP connect, or partial dual-stack poisoning (1 public + 1 private A/AAAA) | `PinnedResolver::resolve` validates **all** returned `SocketAddr`s and freezes them in memory; `connect_tcp` and `ureq::Resolver` connect only to frozen addresses | `pinned_resolver_blocks_unexpected_netloc` & `connect_tcp_loopback_opt_in_succeeds_while_public_only_blocks` |
| NL-06 | URL authority parser differentials (`user@evil`, `host\@127.0.0.1`, control chars, IPv6 `%zone`, port `0`, non-HTTP schemes) | `parse_url` rejects userinfo, backslashes, controls, scoped IPv6 zones, port `0`, and schemes outside `{http, https}` | `url_rejects_userinfo_backslash_zone_and_port_zero` |
| NL-07 | HTTP 301/302/307/308 redirect pivoting from a public URL to an internal target, or cross-origin SSE/callback endpoint hijack | `build_pinned_agent` sets `redirects(0)`; `resolve_same_origin` enforces exact `(scheme, host, port)` equality and blocks `//` protocol-relative URLs | `same_origin_blocks_cross_origin_and_protocol_relative` |
