//! DNS-pinned resolution and TCP connect (eliminates CWE-367 DNS-rebinding TOCTOU).

use crate::{parse_url, Error, ParsedUrl};
use netlatch_ip::{classify, parse_ip_lenient, IpClass};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Policy controlling which IP classes are permitted by [`PinnedResolver`].
///
/// Defaults to [`PinPolicy::public_only()`] (strictly fail-closed: only
/// globally routable public IPs are allowed, even for explicit IP literals).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinPolicy {
    allow_loopback: bool,
}

impl Default for PinPolicy {
    fn default() -> Self {
        Self::public_only()
    }
}

impl PinPolicy {
    /// Allow only globally routable public IPs (`IpClass::Public`).
    #[must_use]
    pub const fn public_only() -> Self {
        Self {
            allow_loopback: false,
        }
    }

    /// Opt-in policy for local loopback testing (`127.0.0.0/8` and `::1`).
    /// Private RFC 1918, link-local, metadata (`169.254.169.254`), and CGNAT
    /// remain blocked.
    #[must_use]
    pub const fn allow_loopback() -> Self {
        Self {
            allow_loopback: true,
        }
    }

    /// Check whether `ip` is permitted by this policy.
    #[must_use]
    pub fn is_allowed(&self, ip: &IpAddr) -> bool {
        match classify(ip) {
            IpClass::Public => true,
            IpClass::Loopback => self.allow_loopback,
            _ => false,
        }
    }
}

/// A single-target DNS-pinned resolver bound to SSRF-validated [`SocketAddr`]s.
///
/// Once constructed via [`PinnedResolver::resolve`], the validated addresses
/// are frozen in memory. Subsequent connects use those exact addresses without
/// performing a second DNS lookup, eliminating DNS-rebinding TOCTOU (CWE-367).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedResolver {
    expected_netloc: String,
    addrs: Vec<SocketAddr>,
}

impl PinnedResolver {
    /// Parse `url`, resolve its host once, validate **every** returned IP
    /// (including explicit IP literals and lenient `inet_aton` forms) against
    /// `policy`, and freeze the validated [`SocketAddr`] list.
    pub fn resolve_url(url: &str, policy: PinPolicy) -> Result<(ParsedUrl, Self), Error> {
        let parsed = parse_url(url)?;
        let resolver = Self::resolve(&parsed, policy)?;
        Ok((parsed, resolver))
    }

    /// Resolve a [`ParsedUrl`] once and validate every IP against `policy`.
    pub fn resolve(url: &ParsedUrl, policy: PinPolicy) -> Result<Self, Error> {
        let expected_netloc = url.netloc();

        // Check both strict and lenient IP literal forms (e.g. `127.1`, `0x7f.1`)
        // so non-canonical IP literals cannot bypass classification.
        if let Some(ip) = url
            .host
            .parse::<IpAddr>()
            .ok()
            .or_else(|| parse_ip_lenient(&url.host))
        {
            if !policy.is_allowed(&ip) {
                return Err(Error::SsrfBlocked {
                    host: url.host.clone(),
                    ip,
                    class: classify(&ip),
                });
            }
            return Ok(Self {
                expected_netloc,
                addrs: vec![SocketAddr::new(ip, url.port)],
            });
        }

        let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port).to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(Error::EmptyResolution(url.host.clone()));
        }
        for addr in &addrs {
            let ip = addr.ip();
            if !policy.is_allowed(&ip) {
                return Err(Error::SsrfBlocked {
                    host: url.host.clone(),
                    ip,
                    class: classify(&ip),
                });
            }
        }
        Ok(Self {
            expected_netloc,
            addrs,
        })
    }

    /// The canonical `host:port` netloc this resolver is pinned to.
    #[must_use]
    pub fn expected_netloc(&self) -> &str {
        &self.expected_netloc
    }

    /// The frozen, SSRF-validated socket addresses.
    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Validate that `netloc` matches the pinned target and return the frozen
    /// addresses (rejecting any unexpected host/port).
    pub fn resolve_pinned(&self, netloc: &str) -> Result<&[SocketAddr], Error> {
        if netloc.eq_ignore_ascii_case(&self.expected_netloc) {
            Ok(&self.addrs)
        } else {
            Err(Error::UnexpectedTarget {
                expected: self.expected_netloc.clone(),
                actual: netloc.to_string(),
            })
        }
    }

    /// Open a blocking [`TcpStream`] directly to the pinned socket addresses
    /// without triggering any second DNS lookup.
    pub fn connect_tcp(&self, timeout: Duration) -> Result<TcpStream, Error> {
        let mut last_err: Option<std::io::Error> = None;
        for &addr in &self.addrs {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = Some(e),
            }
        }
        Err(Error::Io(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no pinned addresses available",
            )
        })))
    }
}

#[cfg(feature = "ureq")]
impl ureq::Resolver for PinnedResolver {
    fn resolve(&self, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
        self.resolve_pinned(netloc)
            .map(|addrs| addrs.to_vec())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))
    }
}

/// Build a hardened `ureq::Agent` bound to `resolver` with automatic redirects
/// disabled (`redirects(0)`), explicit connect/read/write timeouts, and `rustls`.
#[cfg(feature = "ureq")]
#[must_use]
pub fn build_pinned_agent(resolver: PinnedResolver, timeout: Duration) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .resolver(resolver)
        .redirects(0)
        .timeout_connect(timeout)
        .timeout_read(timeout)
        .timeout_write(timeout)
        .build()
}
