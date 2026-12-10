//! # netlatch
//!
//! Fail-closed SSRF protection, strict HTTP(S) URL parsing, and DNS-pinned
//! TCP/HTTP resolution — `#![forbid(unsafe_code)]`, zero async runtime, and
//! zero external dependencies by default.
//!
//! ## Quickstart
//!
//! ```rust
//! use netlatch::{classify_str, parse_url, IpClass, PinPolicy, PinnedResolver};
//!
//! // 1. Offline IANA classification (re-exported from `netlatch-ip`, `#![no_std]`)
//! assert_eq!(classify_str("169.254.169.254").unwrap(), IpClass::Metadata);
//! assert_eq!(classify_str("8.8.8.8").unwrap(), IpClass::Public);
//!
//! // 2. Strict fail-closed URL parsing + DNS-pinned validation
//! let url = parse_url("https://8.8.8.8/v1/hook").unwrap();
//! let resolver = PinnedResolver::resolve(&url, PinPolicy::public_only()).unwrap();
//! assert_eq!(resolver.addrs().len(), 1);
//!
//! // 3. Cloud metadata & private ranges fail closed even as explicit IP literals
//! let meta = parse_url("http://169.254.169.254/latest/meta-data/").unwrap();
//! assert!(PinnedResolver::resolve(&meta, PinPolicy::public_only()).is_err());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod error;
pub mod pin;
pub mod url;

pub use error::Error;
pub use netlatch_ip::{
    classify, classify_cidr, classify_ip_or_cidr, classify_ip_or_cidr_lenient, classify_str,
    classify_v4, classify_v6, is_cidr_public, is_public, parse_cidr, parse_ip, parse_ip_lenient,
    Cidr, IpClass, ParseIpError,
};
pub use pin::{PinPolicy, PinnedResolver};
pub use url::{parse_url, resolve_same_origin, ParsedUrl};

#[cfg(feature = "ureq")]
pub use pin::build_pinned_agent;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn url_rejects_userinfo_backslash_zone_and_port_zero() {
        assert!(parse_url("http://user:pass@example.com/").is_err());
        assert!(parse_url(r"http://example.com\@127.0.0.1/").is_err());
        assert!(parse_url("http://[fe80::1%25eth0]/").is_err());
        assert!(parse_url("http://example.com:0/").is_err());
        assert!(parse_url("ftp://example.com/").is_err());
        assert!(parse_url(r"http://example.com/a\nb").is_ok());
        assert!(parse_url("http://example.com/a\nb").is_err());
    }

    #[test]
    fn public_only_blocks_metadata_private_and_lenient_loopback_literals() {
        for blocked in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://0x7f.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::10.0.0.1]/",
        ] {
            let res = PinnedResolver::resolve_url(blocked, PinPolicy::public_only());
            assert!(
                matches!(res, Err(Error::SsrfBlocked { .. })),
                "expected SsrfBlocked for {blocked}, got {res:?}"
            );
        }
    }

    #[test]
    fn pinned_resolver_blocks_unexpected_netloc() {
        let (_, resolver) =
            PinnedResolver::resolve_url("https://8.8.8.8/hook", PinPolicy::public_only()).unwrap();
        assert!(resolver.resolve_pinned("8.8.8.8:443").is_ok());
        assert!(matches!(
            resolver.resolve_pinned("169.254.169.254:80"),
            Err(Error::UnexpectedTarget { .. })
        ));
    }

    #[test]
    fn same_origin_blocks_cross_origin_and_protocol_relative() {
        let base = parse_url("https://example.com:8443/api/sse").unwrap();
        assert_eq!(
            resolve_same_origin(&base, "/api/messages").unwrap(),
            "https://example.com:8443/api/messages"
        );
        assert!(resolve_same_origin(&base, "//evil.example/x").is_err());
        assert!(matches!(
            resolve_same_origin(&base, "https://evil.example:8443/x"),
            Err(Error::CrossOrigin { .. })
        ));
    }

    #[test]
    fn connect_tcp_loopback_opt_in_succeeds_while_public_only_blocks() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/");

        assert!(matches!(
            PinnedResolver::resolve_url(&url, PinPolicy::public_only()),
            Err(Error::SsrfBlocked { .. })
        ));

        let (_, resolver) = PinnedResolver::resolve_url(&url, PinPolicy::allow_loopback()).unwrap();
        let stream = resolver.connect_tcp(Duration::from_secs(2)).unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), port);
    }
}
