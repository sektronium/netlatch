# netlatch v0.1.0 — Technical Limits & Non-Goals

What `netlatch` does not do and where its boundary ends:

- **Blocking I/O only:** `PinnedResolver` uses `std::net::ToSocketAddrs` and `std::net::TcpStream` (no `tokio` or async runtime). If system DNS stalls, `resolve` blocks until the OS resolver returns.
- **No TLS certificate or HTTP body inspection:** `netlatch` pins the resolved IP/port layer (and disables redirects in `build_pinned_agent`). Application-layer payload validation and TLS root trust remain the responsibility of the TLS/HTTP stack.
- **No IDNA / Unicode domain folding in `parse_url`:** `parse_url` accepts ASCII hostnames and IP literals (`to_ascii_lowercase`). Callers accepting internationalized domain names (IDNs) from untrusted users should normalize/punycode-encode hosts before passing URLs to `parse_url`.
- **Kani scope:** symbolic proofs cover `netlatch-ip` only (`classify*`, `is_public`, `is_cidr_public`, `Cidr`). String parsers (`parse_ip_lenient`, `parse_url`) are tested via unit tests and Miri rather than CBMC.
- **No formal certification:** no third-party audit or compliance certification is claimed.
