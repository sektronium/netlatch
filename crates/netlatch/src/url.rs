//! Strict, zero-dependency HTTP(S) URL parser and same-origin resolver.

use crate::Error;
use core::fmt;
use std::net::Ipv6Addr;

/// A validated `http://` or `https://` URL.
///
/// `Debug` is implemented manually (F-LEAK-01): it shows scheme, host, port
/// and the path component only — query and fragment, which may carry session
/// tokens, are never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Lowercase scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Normalized lowercase host (without brackets for IPv6). See
    /// [`normalize_host`]: fullwidth/dot-variant/percent-encoded spellings
    /// are folded to their ASCII form, so `127.0.0.1` spelled with
    /// fullwidth digits or `%31%32%37...` is stored as `127.0.0.1`.
    pub host: String,
    /// Explicit or default port (`80` for `http`, `443` for `https`).
    pub port: u16,
    /// Path (plus optional query/fragment), always starting with `'/'`.
    pub path: String,
}

impl fmt::Debug for ParsedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // F-LEAK-01: omit query/fragment from Debug output.
        let path_only = self.path.split(['?', '#']).next().unwrap_or("/");
        f.debug_struct("ParsedUrl")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("path", &path_only)
            .finish()
    }
}

impl ParsedUrl {
    /// Host formatted for URL assembly (IPv6 wrapped in `[...]`).
    #[must_use]
    pub fn formatted_host(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// Canonical `host:port` netloc string (IPv6 bracketed).
    #[must_use]
    pub fn netloc(&self) -> String {
        format!("{}:{}", self.formatted_host(), self.port)
    }

    /// Canonical `scheme://host:port` origin string for same-origin checks.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.formatted_host(), self.port)
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

// F-LEAK-01: error messages never echo the raw URL/endpoint (which may carry
// userinfo passwords or sensitive query values); they name only the reason.
fn invalid(reason: &str) -> Error {
    Error::InvalidUrl(reason.to_string())
}

fn parse_port(text: &str) -> Result<u16, Error> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("URL has an invalid port"));
    }
    let port = text
        .parse::<u16>()
        .map_err(|_| invalid("URL has an invalid port"))?;
    if port == 0 {
        return Err(invalid("URL has forbidden port 0"));
    }
    Ok(port)
}

/// Fold fullwidth ASCII (`U+FF01..=U+FF5E`) and Unicode dot variants
/// (`U+3002`, `U+FF61`, `U+2024`, `U+FE52`; `U+FF0E` is covered by the
/// fullwidth range) to ASCII, mirroring WHATWG/UTS46 host folding for the
/// spellings in NET-01 / NL-SSRF-01.
fn fold_host_unicode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\u{ff01}'..='\u{ff5e}' => {
                // Fullwidth ASCII variants map 0xFEE0 below their ASCII form.
                if let Some(folded) = char::from_u32(c as u32 - 0xfee0) {
                    out.push(folded);
                } else {
                    out.push(c);
                }
            }
            '\u{3002}' | '\u{ff61}' | '\u{2024}' | '\u{fe52}' => out.push('.'),
            _ => out.push(c),
        }
    }
    out
}

/// Percent-decode a host strictly once. Malformed escapes and invalid UTF-8
/// are rejected fail-closed; a remaining `%` afterwards (double-encoding) is
/// rejected by [`validate_normalized_host`].
fn percent_decode_host_once(input: &str) -> Result<String, &'static str> {
    if !input.contains('%') {
        return Ok(input.to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("host has a malformed percent-encoding");
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or("host has a malformed percent-encoding")?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or("host has a malformed percent-encoding")?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "host has invalid UTF-8 after percent-decoding")
}

fn validate_normalized_host(host: &str) -> Result<(), &'static str> {
    if host.is_empty() {
        return Err("URL has no host");
    }
    if host.len() > 253 {
        return Err("host exceeds 253 bytes");
    }
    if host.contains('%') {
        return Err("host contains invalid or double-encoded percent sequence");
    }
    if host.contains(':') {
        // Colons are only valid inside a bracketed IPv6 literal, which
        // parse_url validates separately (NET-01: `8.8.8.8:80:80`).
        return Err("host contains a forbidden colon in a non-IPv6 host");
    }
    // NL-SSRF-04: a host ending in a number (WHATWG "ends in a number":
    // last label all-decimal or `0x`-hex) is an IPv4-literal attempt,
    // never a DNS name. Valid inet_aton forms (`127.1`, `0x7f.1`) stay
    // accepted here and are classified/blocked by the pin layer;
    // invalid/overflow forms (`999.1.1.1`, `1.2.3.4.5`, `4294967296`,
    // `example.123`) are rejected instead of passing as hostnames.
    {
        let last = host.rsplit('.').next().unwrap_or("");
        let ends_in_number = (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        if ends_in_number && netlatch_ip::parse_ip_lenient(host).is_none() {
            return Err("host is an invalid IPv4 literal form");
        }
    }
    for label in host.split('.') {
        if label.is_empty() {
            return Err("host contains an empty DNS label");
        }
        if label.len() > 63 {
            return Err("host contains a DNS label over 63 bytes");
        }
        for c in label.chars() {
            if !c.is_ascii() {
                // No IDNA: non-ASCII hosts must arrive punycode-encoded.
                // Anything fullwidth/dot-variant was already folded above,
                // so what remains is rejected, never passed raw to a
                // resolver (NET-01).
                return Err("host is non-ASCII (punycode-encode IDNs before parsing)");
            }
            if !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
                return Err("host contains a forbidden character");
            }
        }
    }
    Ok(())
}

/// Normalize a host spelling for SSRF classification (NET-01, ported from
/// the selektron `normalize_ssrf_host` rules): fold fullwidth/dot-variant
/// characters, percent-decode strictly once, fold again, strip at most one
/// trailing DNS root dot, lowercase, and validate fail-closed.
///
/// Thus `%31%32%37.0.0.1`, fullwidth `１２７.0.0.1`, `127。0。0。1` and
/// `127.0.0.1.` all normalize to the recognizable loopback `127.0.0.1`, and
/// fullwidth `ｌｏｃａｌｈｏｓｔ` normalizes to `localhost`. Non-ASCII that
/// does not fold to ASCII is rejected (no IDNA; use punycode).
///
/// # Errors
/// Returns [`Error::InvalidUrl`] naming the reason (never echoing the input)
/// for empty hosts, malformed/double percent-encoding, colons in non-IPv6
/// hosts, empty DNS labels, forbidden characters, or non-ASCII hosts.
pub fn normalize_host(raw: &str) -> Result<String, Error> {
    let folded_pre = fold_host_unicode(raw);
    let decoded = percent_decode_host_once(&folded_pre).map_err(invalid)?;
    let folded = fold_host_unicode(&decoded).to_ascii_lowercase();
    if folded.ends_with("..") {
        return Err(invalid("host has invalid consecutive trailing dots"));
    }
    let trimmed = folded.strip_suffix('.').unwrap_or(&folded);
    validate_normalized_host(trimmed).map_err(invalid)?;
    Ok(trimmed.to_string())
}

/// Parse an HTTP(S) URL fail-closed without external dependencies.
///
/// Rejects:
/// - schemes other than `http://` and `https://`,
/// - control bytes (`<= 0x20` or `0x7f`) and whitespace,
/// - backslashes (`\`) in the authority (parser differential defense),
/// - userinfo (`@`) in the authority,
/// - bracketed hosts that are not valid IPv6 literals (NET-01:
///   `[evil.example]`), scoped IPv6 zone IDs (`%`), multiple colons in a
///   non-IPv6 authority (NET-01: `8.8.8.8:80:80`), or port `0`,
/// - hosts that do not survive [`normalize_host`] (double percent-encoding,
///   empty labels, forbidden or non-ASCII characters), and invalid
///   IPv4-literal forms ending in a number (NL-SSRF-04: `999.1.1.1`,
///   `1.2.3.4.5`); valid `inet_aton` forms (`127.1`) parse and are
///   classified by the pin layer, never resolved as DNS names.
///
/// Accepted hosts are stored normalized (see [`normalize_host`]), so
/// obfuscated loopback spellings are recognizable as `127.0.0.1` /
/// `localhost` by downstream policy instead of passing as common hostnames.
///
/// Error messages name only the reason; they never echo the URL, userinfo,
/// or query (F-LEAK-01).
pub fn parse_url(url: &str) -> Result<ParsedUrl, Error> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid(
            "URL contains forbidden whitespace or control characters",
        ));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| invalid("URL has no scheme (only http:// and https:// are allowed)"))?;
    let scheme = scheme.to_ascii_lowercase();
    let port_default = default_port(&scheme)
        .ok_or_else(|| invalid("unsupported URL scheme (only http:// and https://)"))?;
    let auth_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    if rest.as_bytes().get(auth_end) == Some(&b'\\') {
        return Err(invalid("URL contains a backslash in authority"));
    }
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    let path = if tail.starts_with('/') {
        tail.to_string()
    } else if tail.is_empty() {
        "/".to_string()
    } else {
        format!("/{tail}")
    };
    if authority.contains('@') {
        return Err(invalid("URL must not contain userinfo (@)"));
    }
    if authority.is_empty() {
        return Err(invalid("URL has no host"));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| invalid("URL has a malformed IPv6 host"))?;
        if host.contains('%') {
            return Err(invalid("URL contains a scoped IPv6 zone ID"));
        }
        // NET-01: brackets are for IPv6 literals only.
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(invalid("URL bracketed host is not a valid IPv6 literal"));
        }
        let port = if after.is_empty() {
            port_default
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p)?
        } else {
            return Err(invalid("URL has unexpected characters after IPv6 host"));
        };
        (host.to_ascii_lowercase(), port)
    } else {
        // NET-01: at most one colon (host:port) outside brackets; a second
        // colon means the "host" itself contained one (`8.8.8.8:80:80`).
        // Fullwidth colons fold to ':' inside normalize_host and are then
        // rejected there, so they cannot smuggle a port either.
        let mut parts = authority.split(':');
        let host_raw = parts.next().unwrap_or("");
        let port = match (parts.next(), parts.next()) {
            (None, _) => port_default,
            (Some(p), None) => parse_port(p)?,
            (Some(_), Some(_)) => {
                return Err(invalid(
                    "URL authority contains multiple colons in a non-IPv6 host",
                ));
            }
        };
        (normalize_host(host_raw)?, port)
    };
    if host.is_empty() {
        return Err(invalid("URL has no host"));
    }
    Ok(ParsedUrl {
        scheme,
        host,
        port,
        path,
    })
}

/// Resolve a relative or absolute endpoint against `base` and enforce strict
/// same-origin (`scheme`, `host`, `port`).
///
/// Errors never echo the endpoint (F-LEAK-01): a cross-origin error carries
/// only the redacted origin (`scheme://host:port`) of the endpoint.
pub fn resolve_same_origin(base: &ParsedUrl, endpoint: &str) -> Result<String, Error> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err(invalid("empty endpoint"));
    }
    if endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid(
            "endpoint contains forbidden whitespace or control characters",
        ));
    }
    if endpoint.starts_with("//") || endpoint.starts_with('\\') {
        return Err(invalid("endpoint uses a protocol-relative authority"));
    }
    let eb = endpoint.as_bytes();
    let is_http = (eb.len() >= 7 && eb[..7].eq_ignore_ascii_case(b"http://"))
        || (eb.len() >= 8 && eb[..8].eq_ignore_ascii_case(b"https://"));
    let host_fmt = base.formatted_host();
    let absolute = if is_http {
        endpoint.to_string()
    } else if endpoint.contains("://") {
        return Err(invalid("endpoint uses a disallowed scheme"));
    } else if let Some(path) = endpoint.strip_prefix('/') {
        format!("{}://{}:{}/{}", base.scheme, host_fmt, base.port, path)
    } else {
        let base_path_only = base.path.split(['?', '#']).next().unwrap_or("/");
        let dir = match base_path_only.rfind('/') {
            Some(i) => &base_path_only[..i + 1],
            None => "/",
        };
        format!(
            "{}://{}:{}{}{}",
            base.scheme, host_fmt, base.port, dir, endpoint
        )
    };
    let parsed = parse_url(&absolute)?;
    if parsed.scheme != base.scheme || parsed.host != base.host || parsed.port != base.port {
        return Err(Error::CrossOrigin {
            expected: base.origin(),
            // F-LEAK-01: redacted origin only, never the raw endpoint
            // (which may carry userinfo or a sensitive query).
            actual: parsed.origin(),
        });
    }
    Ok(absolute)
}
