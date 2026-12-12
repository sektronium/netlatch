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
pub use pin::{PinPolicy, PinnedResolver, MAX_POLICY_RULES};
pub use url::{normalize_host, parse_url, resolve_same_origin, ParsedUrl};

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

    // NL-SSRF-03: unbracketed/multi-colon IPv6 in the authority is
    // rejected (absorbed by NET-01's one-colon rule; regression lock).
    // NL-SSRF-04: invalid IPv4 forms ending in a number are rejected,
    // not stored as hostnames; valid inet_aton forms still parse and
    // are blocked by the pin layer.
    #[test]
    fn nl_ssrf03_04_invalid_ip_forms_rejected() {
        for bad in [
            "http://2001:db8::1/",
            "http://::1/",
            "http://8.8.8.8:80:80/",
            "http://999.1.1.1/",
            "http://256.256.256.256/",
            "http://1.2.3.4.5/",
            "http://1.2.3.999/",
            "http://4294967296/",
            "http://0x100000000/",
            "http://127.16777216/",
            "http://example.123/",
            "http://123.16777216/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad} must be rejected");
        }
        // Controls: valid forms and ordinary names still parse.
        for good in [
            "http://8.8.8.8/",
            "http://127.1/",
            "http://0x7f.1/",
            "http://example.com/",
            "http://123.example.com/",
            "http://[2001:db8::1]/",
        ] {
            assert!(parse_url(good).is_ok(), "{good} must parse");
        }
        // The lenient loopback forms that parse are blocked when pinned.
        assert!(PinnedResolver::resolve_url("http://127.1/", PinPolicy::public_only()).is_err());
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
    #[cfg_attr(miri, ignore = "socket() unsupported under Miri isolation")]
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
    // NET-01: the 4 audit forms + 13 NL-SSRF-01 spellings (17 total, with
    // overlap) must be rejected or normalized to a recognizable loopback;
    // 0/17 may pass as a common hostname.
    #[test]
    fn net01_obfuscated_loopback_spellings_normalize_or_reject() {
        let spellings: [(&str, Option<&str>); 17] = [
            // 4 audit forms (2 overlap the battery list).
            ("http://%31%32%37.0.0.1/", Some("127.0.0.1")),
            ("http://[evil.example]/", None),
            ("http://8.8.8.8:80:80/", None),
            (
                "http://\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/",
                Some("localhost"),
            ),
            // 13 NL-SSRF-01 battery spellings B01-B13.
            ("http://127.0.0.1./", Some("127.0.0.1")),
            ("http://\u{ff11}\u{ff12}\u{ff17}.0.0.1/", Some("127.0.0.1")),
            ("http://127\u{3002}0\u{3002}0\u{3002}1/", Some("127.0.0.1")),
            ("http://127\u{ff61}0\u{ff61}0\u{ff61}1/", Some("127.0.0.1")),
            (
                "http://\u{ff4c}\u{ff4f}\u{ff43}\u{ff41}\u{ff4c}\u{ff48}\u{ff4f}\u{ff53}\u{ff54}/",
                Some("localhost"),
            ),
            ("http://localhost\u{3002}/", Some("localhost")),
            ("http://127.0.0.1\u{3002}/", Some("127.0.0.1")),
            (
                "http://0x7f\u{3002}0\u{3002}0\u{3002}1/",
                Some("0x7f.0.0.1"),
            ),
            (
                "http://\u{ff11}\u{ff12}\u{ff17}\u{3002}\u{ff10}\u{3002}\u{ff10}\u{3002}\u{ff11}/",
                Some("127.0.0.1"),
            ),
            ("http://%31%32%37.0.0.1/", Some("127.0.0.1")),
            ("http://127%2e0%2e0%2e1/", Some("127.0.0.1")),
            ("http://%31%32%37%2e%30%2e%30%2e%31/", Some("127.0.0.1")),
            ("http://0x7f%2e0%2e0%2e1/", Some("0x7f.0.0.1")),
        ];
        assert_eq!(spellings.len(), 17);
        for (url, expected_host) in spellings {
            match (parse_url(url), expected_host) {
                (Ok(parsed), Some(host)) => assert_eq!(parsed.host, host, "{url}"),
                (Err(_), None) => {}
                (other, expected) => panic!("{url}: got {other:?}, expected host {expected:?}"),
            }
            // Pinned flow blocks every one of the 17 under public_only.
            assert!(
                PinnedResolver::resolve_url(url, PinPolicy::public_only()).is_err(),
                "pinned flow must block {url}"
            );
        }
        // Controls keep parsing.
        assert_eq!(
            parse_url("http://example.com/").unwrap().host,
            "example.com"
        );
        assert_eq!(parse_url("http://8.8.8.8/").unwrap().host, "8.8.8.8");
        let v6 = parse_url("http://[::1]:8080/").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("::1", 8080));
        assert!(PinnedResolver::resolve_url("http://8.8.8.8/", PinPolicy::public_only()).is_ok());
        // Double-encoding and non-ASCII (non-folding) hosts fail closed.
        assert!(parse_url("http://%2531%2532%2537.0.0.1/").is_err());
        assert!(parse_url("http://m\u{00fc}nchen.example/").is_err());
        assert!(parse_url("http://xn--mnchen-3ya.example/").is_ok());
    }

    // F-LEAK-01: errors and Debug never echo password/userinfo/query.
    #[test]
    fn fleak01_errors_and_debug_redact_secrets() {
        let err = parse_url("http://user:s3cret@example.com/").unwrap_err();
        for rendered in [format!("{err}"), format!("{err:?}")] {
            assert!(!rendered.contains("s3cret"), "{rendered}");
            assert!(!rendered.contains("user:"), "{rendered}");
            assert!(rendered.contains("userinfo"), "{rendered}");
        }
        let base = parse_url("https://example.com/api").unwrap();
        let err = resolve_same_origin(&base, "https://evil.example/x?session=xyz987").unwrap_err();
        for rendered in [format!("{err}"), format!("{err:?}")] {
            assert!(!rendered.contains("xyz987"), "{rendered}");
            assert!(!rendered.contains("session"), "{rendered}");
        }
        let parsed = parse_url("https://example.com/x?session=xyz987#frag987").unwrap();
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("xyz987"), "{debug}");
        assert!(!debug.contains("frag987"), "{debug}");
        assert!(debug.contains("example.com"), "{debug}");
    }

    // NET-02: allow/deny CIDR + host, precedence, control = current behavior.
    #[test]
    fn net02_pin_policy_cidr_and_host_rules() {
        use std::net::IpAddr;
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Deny a specific public /32.
        let policy =
            PinPolicy::public_only().with_deny_cidr(parse_cidr("168.63.129.16/32").unwrap());
        assert!(!policy.is_allowed(&ip("168.63.129.16")));
        assert!(policy.is_allowed(&ip("8.8.8.8")));
        // Embedded form cannot dodge the deny.
        assert!(!policy.is_allowed(&ip("::ffff:168.63.129.16")));
        // Explicit RFC1918 allow permits only the named range.
        let policy = PinPolicy::public_only().with_allow_cidr(parse_cidr("10.0.0.0/8").unwrap());
        assert!(policy.is_allowed(&ip("10.1.2.3")));
        assert!(!policy.is_allowed(&ip("192.168.1.1")));
        assert!(!policy.is_allowed(&ip("127.0.0.1")));
        assert!(policy.is_allowed(&ip("8.8.8.8")));
        // Deny beats allow; metadata is never allow-able.
        let policy = PinPolicy::public_only()
            .with_allow_cidr(parse_cidr("10.0.0.0/8").unwrap())
            .with_deny_cidr(parse_cidr("10.9.0.0/16").unwrap())
            .with_allow_cidr(parse_cidr("169.254.169.254/32").unwrap());
        assert!(policy.is_allowed(&ip("10.1.2.3")));
        assert!(!policy.is_allowed(&ip("10.9.1.1")));
        assert!(!policy.is_allowed(&ip("169.254.169.254")));
        // Host rules: deny by name (normalized), allow-host exception.
        let policy = PinPolicy::public_only().with_deny_host("evil.example");
        assert!(policy.host_is_denied("EVIL.example."));
        assert!(!policy.is_allowed_for_host("evil.example", &ip("8.8.8.8")));
        assert!(matches!(
            PinnedResolver::resolve_url("http://evil.example/", policy),
            Err(Error::HostBlocked { .. })
        ));
        let policy = PinPolicy::public_only().with_allow_host("internal.example");
        assert!(policy.is_allowed_for_host("internal.example", &ip("10.0.0.5")));
        assert!(!policy.is_allowed_for_host("other.example", &ip("10.0.0.5")));
        assert!(!policy.is_allowed_for_host("internal.example", &ip("169.254.169.254")));
        // Control: public_only() without exceptions = previous behavior.
        let policy = PinPolicy::public_only();
        assert!(policy.is_allowed(&ip("8.8.8.8")));
        assert!(!policy.is_allowed(&ip("127.0.0.1")));
        assert!(!policy.is_allowed(&ip("10.0.0.1")));
        assert!(!policy.is_allowed(&ip("169.254.169.254")));
        assert!(policy.is_allowed(&ip("168.63.129.16")));
        // DNS-timeout entry point resolves literals without new deps.
        let (_, resolver) = PinnedResolver::resolve_url_timeout(
            "http://8.8.8.8/",
            PinPolicy::public_only(),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(resolver.addrs().len(), 1);
    }

    // NET-03: optional cloud profile denies 168.63.129.16/32 fail-closed.
    #[test]
    fn net03_cloud_profile_denies_wireserver() {
        use std::net::IpAddr;
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // Profile off: IANA classification stands (Public, documented).
        assert_eq!(classify_str("168.63.129.16").unwrap(), IpClass::Public);
        assert!(PinPolicy::public_only().is_allowed(&ip("168.63.129.16")));
        // Profile on: denied, including embedded form and pinned flow.
        let policy = PinPolicy::public_only().with_cloud_profile(true);
        assert!(policy.cloud_profile_enabled());
        assert!(!policy.is_allowed(&ip("168.63.129.16")));
        assert!(!policy.is_allowed(&ip("::ffff:168.63.129.16")));
        assert!(matches!(
            PinnedResolver::resolve_url("http://168.63.129.16/", policy),
            Err(Error::SsrfBlocked { .. })
        ));
        // 8.8.8.8 allowed in both modes; neighbors unaffected by profile.
        assert!(policy.is_allowed(&ip("8.8.8.8")));
        assert!(PinPolicy::public_only().is_allowed(&ip("8.8.8.8")));
        assert!(policy.is_allowed(&ip("168.63.129.17")));
    }
}
