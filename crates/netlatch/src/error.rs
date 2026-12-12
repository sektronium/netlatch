//! Error types for `netlatch`.

use core::fmt;
use netlatch_ip::IpClass;
use std::net::IpAddr;

/// Errors returned by URL parsing, origin validation, DNS pinning, or TCP connect.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The URL or endpoint failed strict fail-closed validation. The
    /// message names only the reason; it never echoes the raw URL,
    /// userinfo, or query (F-LEAK-01).
    InvalidUrl(String),
    /// A relative or absolute endpoint violated strict same-origin (scheme, host, port).
    CrossOrigin {
        /// Expected origin (`scheme://host:port`).
        expected: String,
        /// Observed origin (`scheme://host:port`), redacted: never the raw
        /// endpoint, so userinfo/query/fragment cannot leak (F-LEAK-01).
        actual: String,
    },
    /// Target host is denied by name in the [`crate::PinPolicy`]
    /// (`with_deny_host`), regardless of what it resolves to (NET-02).
    HostBlocked {
        /// Normalized denied host string.
        host: String,
    },
    /// Target resolved to (or explicitly named) a non-allowed IP address.
    SsrfBlocked {
        /// Target host string.
        host: String,
        /// Disallowed IP address.
        ip: IpAddr,
        /// Deterministic IANA classification.
        class: IpClass,
    },
    /// Hostname resolved to zero socket addresses.
    EmptyResolution(String),
    /// Resolver was queried for a `host:port` other than the pinned target.
    UnexpectedTarget {
        /// Expected `host:port`.
        expected: String,
        /// Observed `host:port`.
        actual: String,
    },
    /// Underlying OS I/O error during DNS resolution or TCP connect.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::CrossOrigin { expected, actual } => {
                write!(
                    f,
                    "endpoint origin {actual} is not same-origin as {expected}"
                )
            }
            Self::HostBlocked { host } => {
                write!(f, "SSRF blocked: host {host:?} is denied by policy")
            }
            Self::SsrfBlocked { host, ip, class } => {
                write!(
                    f,
                    "SSRF blocked: host {host:?} resolved to {ip} ({})",
                    class.as_str()
                )
            }
            Self::EmptyResolution(host) => write!(f, "host {host:?} resolved to no addresses"),
            Self::UnexpectedTarget { expected, actual } => {
                write!(
                    f,
                    "DNS pinning blocked unexpected target {actual:?} (expected {expected:?})"
                )
            }
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
