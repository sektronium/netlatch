//! Strict, zero-dependency HTTP(S) URL parser and same-origin resolver.

use crate::Error;

/// A validated `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// Lowercase scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Lowercase host (without brackets for IPv6).
    pub host: String,
    /// Explicit or default port (`80` for `http`, `443` for `https`).
    pub port: u16,
    /// Path (plus optional query/fragment), always starting with `'/'`.
    pub path: String,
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

fn parse_port(text: &str, url: &str) -> Result<u16, Error> {
    let port = text
        .parse::<u16>()
        .map_err(|_| Error::InvalidUrl(format!("URL {url:?} has an invalid port {text:?}")))?;
    if port == 0 {
        return Err(Error::InvalidUrl(format!(
            "URL {url:?} has forbidden port 0"
        )));
    }
    Ok(port)
}

/// Parse an HTTP(S) URL fail-closed without external dependencies.
///
/// Rejects:
/// - schemes other than `http://` and `https://`,
/// - control bytes (`<= 0x20` or `0x7f`) and whitespace,
/// - backslashes (`\`) in the authority (parser differential defense),
/// - userinfo (`@`) in the authority,
/// - malformed IPv6 brackets, scoped IPv6 zone IDs (`%`), or port `0`.
pub fn parse_url(url: &str) -> Result<ParsedUrl, Error> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::InvalidUrl(format!(
            "URL {url:?} contains forbidden whitespace or control characters"
        )));
    }
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        Error::InvalidUrl(format!(
            "URL {url:?} has no scheme (only http:// and https:// are allowed)"
        ))
    })?;
    let scheme = scheme.to_ascii_lowercase();
    let port_default = default_port(&scheme).ok_or_else(|| {
        Error::InvalidUrl(format!(
            "unsupported URL scheme {scheme:?} (only http:// and https://)"
        ))
    })?;
    let auth_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    if rest.as_bytes().get(auth_end) == Some(&b'\\') {
        return Err(Error::InvalidUrl(format!(
            "URL {url:?} contains a backslash in authority"
        )));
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
        return Err(Error::InvalidUrl(format!(
            "URL {url:?} must not contain userinfo (@)"
        )));
    }
    if authority.is_empty() {
        return Err(Error::InvalidUrl(format!("URL {url:?} has no host")));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| Error::InvalidUrl(format!("URL {url:?} has a malformed IPv6 host")))?;
        if host.contains('%') {
            return Err(Error::InvalidUrl(format!(
                "URL {url:?} contains a scoped IPv6 zone ID"
            )));
        }
        let port = if after.is_empty() {
            port_default
        } else if let Some(p) = after.strip_prefix(':') {
            parse_port(p, url)?
        } else {
            return Err(Error::InvalidUrl(format!(
                "URL {url:?} has unexpected characters after IPv6 host"
            )));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty() {
            (h.to_string(), parse_port(p, url)?)
        } else {
            return Err(Error::InvalidUrl(format!(
                "URL {url:?} has an invalid port {p:?}"
            )));
        }
    } else {
        (authority.to_string(), port_default)
    };
    if host.is_empty() {
        return Err(Error::InvalidUrl(format!("URL {url:?} has no host")));
    }
    Ok(ParsedUrl {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path,
    })
}

/// Resolve a relative or absolute endpoint against `base` and enforce strict
/// same-origin (`scheme`, `host`, `port`).
pub fn resolve_same_origin(base: &ParsedUrl, endpoint: &str) -> Result<String, Error> {
    let endpoint = endpoint.trim();
    if endpoint.is_empty() {
        return Err(Error::InvalidUrl("empty endpoint".to_string()));
    }
    if endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(Error::InvalidUrl(format!(
            "endpoint {endpoint:?} contains forbidden whitespace or control characters"
        )));
    }
    if endpoint.starts_with("//") || endpoint.starts_with('\\') {
        return Err(Error::InvalidUrl(format!(
            "endpoint {endpoint:?} uses a protocol-relative authority"
        )));
    }
    let eb = endpoint.as_bytes();
    let is_http = (eb.len() >= 7 && eb[..7].eq_ignore_ascii_case(b"http://"))
        || (eb.len() >= 8 && eb[..8].eq_ignore_ascii_case(b"https://"));
    let host_fmt = base.formatted_host();
    let absolute = if is_http {
        endpoint.to_string()
    } else if endpoint.contains("://") {
        return Err(Error::InvalidUrl(format!(
            "endpoint {endpoint:?} uses a disallowed scheme"
        )));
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
            actual: endpoint.to_string(),
        });
    }
    Ok(absolute)
}
