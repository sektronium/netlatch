# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a vulnerability.** Report it privately via
GitHub Security Advisories for `sektronium/netlatch` (`Security` -> `Report a vulnerability`).

Please include the crate (`netlatch-ip` or `netlatch`), version (`v0.1.0`), minimal
reproducing input, and expected vs. actual behavior.

## Supported versions

| Version | Supported |
| --- | --- |
| `0.1.0` (`2026-12-10`) | Yes |

## Lab rules

Tests and examples must remain loopback-strict (`127.0.0.1` / `[::1]`) and must
never send live network traffic to external hosts or cloud metadata endpoints
(`169.254.169.254`).
