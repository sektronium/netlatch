//! DNS-pinned resolution and TCP connect (eliminates CWE-367 DNS-rebinding TOCTOU).

use crate::url::normalize_host;
use crate::{parse_url, Error, ParsedUrl};
use netlatch_ip::{classify, parse_ip_lenient, Cidr, IpClass};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Maximum number of allow/deny CIDR rules (and, separately, host rules) a
/// [`PinPolicy`] can hold. Fixed capacity keeps the policy `Copy` and the
/// zero-dependency core allocation-free (NET-02).
pub const MAX_POLICY_RULES: usize = 8;

/// Azure WireServer / host-node virtual IP. Classified `Public` by IANA
/// tables (it is not special-purpose), so it is only blocked when the
/// optional cloud profile is enabled (NET-03).
const CLOUD_INFRA_DENY: [Ipv4Addr; 1] = [Ipv4Addr::new(168, 63, 129, 16)];

/// A normalized host rule stored inline (no allocation, `Copy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostRule {
    bytes: [u8; 128],
    len: u8,
}

impl HostRule {
    fn new(normalized: &str) -> Option<Self> {
        let raw = normalized.as_bytes();
        if raw.is_empty() || raw.len() > 128 {
            return None;
        }
        let mut bytes = [0u8; 128];
        bytes[..raw.len()].copy_from_slice(raw);
        #[allow(clippy::cast_possible_truncation)]
        Some(Self {
            bytes,
            len: raw.len() as u8,
        })
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }
}

/// Policy controlling which IPs/hosts are permitted by [`PinnedResolver`].
///
/// Defaults to [`PinPolicy::public_only()`] (strictly fail-closed: only
/// globally routable public IPs are allowed, even for explicit IP literals).
///
/// On top of the base class check, explicit rules can be layered with the
/// `with_*` builders (NET-02/NET-03), without new dependencies and without
/// changing the existing constructors or [`PinPolicy::is_allowed`]:
///
/// ```rust
/// use netlatch::{parse_cidr, PinPolicy};
/// use std::net::IpAddr;
///
/// let policy = PinPolicy::public_only()
///     .with_deny_cidr(parse_cidr("168.63.129.16/32").unwrap());
/// assert!(!policy.is_allowed(&"168.63.129.16".parse::<IpAddr>().unwrap()));
/// assert!(policy.is_allowed(&"8.8.8.8".parse::<IpAddr>().unwrap()));
/// ```
///
/// Precedence, fail-closed first: deny CIDR / deny host / cloud profile
/// override everything; metadata (`169.254.169.254`) and unspecified
/// addresses are never allowed, even by an explicit allow rule; then allow
/// CIDR / allow host exceptions; then the base class check
/// (`public_only` / `allow_loopback`). CIDR matching also sees through
/// IPv4-mapped/translated/NAT64 embeddings, so `::ffff:168.63.129.16`
/// cannot dodge a `168.63.129.16/32` deny.
///
/// Each rule list holds at most [`MAX_POLICY_RULES`] entries. The `try_*`
/// builders return `None` when a rule cannot be stored (list full, or an
/// invalid/over-long host rule); the `with_*` builders instead fail closed:
/// an un-storable *deny* rule makes the policy deny everything, and an
/// un-storable *allow* rule is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinPolicy {
    allow_loopback: bool,
    cloud_profile: bool,
    deny_all: bool,
    allow_cidrs: [Option<Cidr>; MAX_POLICY_RULES],
    deny_cidrs: [Option<Cidr>; MAX_POLICY_RULES],
    allow_hosts: [Option<HostRule>; MAX_POLICY_RULES],
    deny_hosts: [Option<HostRule>; MAX_POLICY_RULES],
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
            cloud_profile: false,
            deny_all: false,
            allow_cidrs: [None; MAX_POLICY_RULES],
            deny_cidrs: [None; MAX_POLICY_RULES],
            allow_hosts: [None; MAX_POLICY_RULES],
            deny_hosts: [None; MAX_POLICY_RULES],
        }
    }

    /// Opt-in policy for local loopback testing (`127.0.0.0/8` and `::1`).
    /// Private RFC 1918, link-local, metadata (`169.254.169.254`), and CGNAT
    /// remain blocked.
    #[must_use]
    pub const fn allow_loopback() -> Self {
        let mut policy = Self::public_only();
        policy.allow_loopback = true;
        policy
    }

    /// Enable/disable the optional cloud-infrastructure profile (NET-03):
    /// known cloud host-node addresses (currently Azure WireServer
    /// `168.63.129.16/32`, IANA-`Public` but not a legitimate fetch target)
    /// are denied. Disabled by default; classification is unchanged.
    #[must_use]
    pub const fn with_cloud_profile(mut self, enabled: bool) -> Self {
        self.cloud_profile = enabled;
        self
    }

    /// Whether the cloud-infrastructure profile is enabled (NET-03).
    #[must_use]
    pub const fn cloud_profile_enabled(&self) -> bool {
        self.cloud_profile
    }

    /// Add an allow-CIDR exception (e.g. an explicit RFC 1918 range for a
    /// legitimate internal webhook). Only the named range is permitted;
    /// deny rules, the cloud profile, and the metadata/unspecified hard
    /// block still win. Fail-closed on overflow: the rule is dropped.
    #[must_use]
    pub fn with_allow_cidr(self, cidr: Cidr) -> Self {
        self.try_allow_cidr(cidr).unwrap_or(self)
    }

    /// Add a deny-CIDR rule (e.g. `168.63.129.16/32`). Deny wins over allow
    /// and over the base class check. Fail-closed on overflow: the policy
    /// denies everything rather than silently dropping a deny.
    #[must_use]
    pub fn with_deny_cidr(self, cidr: Cidr) -> Self {
        self.try_deny_cidr(cidr)
            .unwrap_or_else(|| self.deny_everything())
    }

    /// Fallible [`PinPolicy::with_allow_cidr`]: `None` if the list is full.
    #[must_use]
    pub fn try_allow_cidr(mut self, cidr: Cidr) -> Option<Self> {
        insert_cidr(&mut self.allow_cidrs, cidr).then_some(self)
    }

    /// Fallible [`PinPolicy::with_deny_cidr`]: `None` if the list is full.
    #[must_use]
    pub fn try_deny_cidr(mut self, cidr: Cidr) -> Option<Self> {
        insert_cidr(&mut self.deny_cidrs, cidr).then_some(self)
    }

    /// Add an allow-host exception: this (normalized) host may resolve to
    /// an otherwise non-public IP. Deny rules, the cloud profile, and the
    /// metadata/unspecified hard block still win. The host is normalized
    /// with [`normalize_host`], so obfuscated spellings match the canonical
    /// name. Fail-closed: an invalid/over-long/full rule is dropped.
    #[must_use]
    pub fn with_allow_host(self, host: &str) -> Self {
        self.try_allow_host(host).unwrap_or(self)
    }

    /// Add a deny-host rule: this (normalized) host is blocked by name,
    /// whatever it resolves to. Fail-closed: an invalid/over-long/full
    /// rule makes the policy deny everything rather than drop a deny.
    #[must_use]
    pub fn with_deny_host(self, host: &str) -> Self {
        self.try_deny_host(host)
            .unwrap_or_else(|| self.deny_everything())
    }

    /// Fallible [`PinPolicy::with_allow_host`].
    #[must_use]
    pub fn try_allow_host(mut self, host: &str) -> Option<Self> {
        let rule = HostRule::new(&normalize_host_rule(host)?)?;
        insert_host(&mut self.allow_hosts, rule).then_some(self)
    }

    /// Fallible [`PinPolicy::with_deny_host`].
    #[must_use]
    pub fn try_deny_host(mut self, host: &str) -> Option<Self> {
        let rule = HostRule::new(&normalize_host_rule(host)?)?;
        insert_host(&mut self.deny_hosts, rule).then_some(self)
    }

    const fn deny_everything(mut self) -> Self {
        self.deny_all = true;
        self
    }

    /// `true` iff `host` (normalized before comparison; un-normalizable
    /// hosts are treated as denied, fail-closed) is denied by name or the
    /// policy is in deny-everything overflow state.
    #[must_use]
    pub fn host_is_denied(&self, host: &str) -> bool {
        if self.deny_all {
            return true;
        }
        let Some(normalized) = normalize_host_rule(host) else {
            return true;
        };
        self.deny_hosts
            .iter()
            .flatten()
            .any(|rule| rule.as_str() == normalized)
    }

    fn host_is_allow_listed(&self, normalized_host: &str) -> bool {
        self.allow_hosts
            .iter()
            .flatten()
            .any(|rule| rule.as_str() == normalized_host)
    }

    /// Hard blocks that no allow rule can override: deny-everything
    /// overflow, deny CIDR, cloud profile, metadata, unspecified.
    fn hard_blocked(&self, ip: &IpAddr) -> bool {
        if self.deny_all {
            return true;
        }
        if self
            .deny_cidrs
            .iter()
            .flatten()
            .any(|cidr| cidr_matches(cidr, ip))
        {
            return true;
        }
        if self.cloud_profile {
            if let Some(v4) = embedded_or_self_v4(ip) {
                if CLOUD_INFRA_DENY.contains(&v4) {
                    return true;
                }
            }
        }
        matches!(classify(ip), IpClass::Metadata | IpClass::Unspecified)
    }

    /// Check whether `ip` is permitted by this policy (host rules not
    /// considered; see [`PinPolicy::is_allowed_for_host`]).
    #[must_use]
    pub fn is_allowed(&self, ip: &IpAddr) -> bool {
        if self.hard_blocked(ip) {
            return false;
        }
        if self
            .allow_cidrs
            .iter()
            .flatten()
            .any(|cidr| cidr_matches(cidr, ip))
        {
            return true;
        }
        match classify(ip) {
            IpClass::Public => true,
            IpClass::Loopback => self.allow_loopback,
            _ => false,
        }
    }

    /// Check whether `ip` is permitted for `host`: deny-host wins, then
    /// [`PinPolicy::is_allowed`], then an allow-host exception (which still
    /// cannot override deny/cloud/metadata hard blocks).
    #[must_use]
    pub fn is_allowed_for_host(&self, host: &str, ip: &IpAddr) -> bool {
        if self.host_is_denied(host) {
            return false;
        }
        if self.is_allowed(ip) {
            return true;
        }
        if self.hard_blocked(ip) {
            return false;
        }
        match normalize_host_rule(host) {
            Some(normalized) => self.host_is_allow_listed(&normalized),
            None => false,
        }
    }
}

/// Normalize a host-rule / host argument: IP literals (optionally
/// bracketed IPv6) are kept as their lowercase literal form; names go
/// through [`normalize_host`] so obfuscated spellings match canonically.
fn normalize_host_rule(host: &str) -> Option<String> {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return Some(unbracketed.to_ascii_lowercase());
    }
    normalize_host(unbracketed).ok()
}

fn insert_cidr(list: &mut [Option<Cidr>; MAX_POLICY_RULES], cidr: Cidr) -> bool {
    for slot in list.iter_mut() {
        if slot.is_none() {
            *slot = Some(cidr);
            return true;
        }
    }
    false
}

fn insert_host(list: &mut [Option<HostRule>; MAX_POLICY_RULES], rule: HostRule) -> bool {
    for slot in list.iter_mut() {
        if slot.is_none() {
            *slot = Some(rule);
            return true;
        }
    }
    false
}

/// The IPv4 address an IP denotes: itself for IPv4, or the embedded IPv4
/// for IPv4-mapped (`::ffff:a.b.c.d`), IPv4-translated (`::ffff:0:a.b.c.d`)
/// and NAT64 well-known (`64:ff9b::a.b.c.d`) IPv6 — the same embeddings
/// `netlatch_ip::classify` re-evaluates, so CIDR/cloud rules cannot be
/// dodged by respelling an IPv4 target as IPv6.
fn embedded_or_self_v4(ip: &IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(*v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Some(v4);
            }
            let octets = v6.octets();
            let nat64 = octets[..12] == [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
            let translated = octets[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0];
            if nat64 || translated {
                Some(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ))
            } else {
                None
            }
        }
    }
}

fn cidr_matches(cidr: &Cidr, ip: &IpAddr) -> bool {
    if cidr.contains(ip) {
        return true;
    }
    // An IPv4 CIDR also matches IPv6 embeddings of addresses inside it.
    match embedded_or_self_v4(ip) {
        Some(v4) => cidr.contains(&IpAddr::V4(v4)),
        None => false,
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

    /// Like [`PinnedResolver::resolve_url`], but bound the (blocking) DNS
    /// resolution by `timeout` (NET-02). Implemented with a std thread +
    /// channel, so the core stays zero-dependency; if the timeout fires,
    /// the detached resolver thread may linger until the OS resolver
    /// returns, but the caller fails closed with a `TimedOut` I/O error
    /// and no addresses are pinned.
    pub fn resolve_url_timeout(
        url: &str,
        policy: PinPolicy,
        timeout: Duration,
    ) -> Result<(ParsedUrl, Self), Error> {
        let parsed = parse_url(url)?;
        let resolver = Self::resolve_timeout(&parsed, policy, timeout)?;
        Ok((parsed, resolver))
    }

    /// Like [`PinnedResolver::resolve`], but bound DNS resolution by
    /// `timeout`; see [`PinnedResolver::resolve_url_timeout`].
    pub fn resolve_timeout(
        url: &ParsedUrl,
        policy: PinPolicy,
        timeout: Duration,
    ) -> Result<Self, Error> {
        let owned = url.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(Self::resolve(&owned, policy));
        });
        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DNS resolution timed out",
            ))),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "DNS resolver thread terminated",
                )))
            }
        }
    }

    /// Resolve a [`ParsedUrl`] once and validate every IP against `policy`.
    pub fn resolve(url: &ParsedUrl, policy: PinPolicy) -> Result<Self, Error> {
        let expected_netloc = url.netloc();

        // NET-02: deny-by-name applies before any DNS lookup or literal use.
        if policy.host_is_denied(&url.host) {
            return Err(Error::HostBlocked {
                host: url.host.clone(),
            });
        }

        // Check both strict and lenient IP literal forms (e.g. `127.1`, `0x7f.1`)
        // so non-canonical IP literals cannot bypass classification.
        if let Some(ip) = url
            .host
            .parse::<IpAddr>()
            .ok()
            .or_else(|| parse_ip_lenient(&url.host))
        {
            if !policy.is_allowed_for_host(&url.host, &ip) {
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
            if !policy.is_allowed_for_host(&url.host, &ip) {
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
                // F-LEAK-01: never echo a caller-supplied string verbatim;
                // a netloc is host:port, anything else is redacted.
                actual: redact_netloc(netloc),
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

/// Keep only a plausible `host:port` shape; redact anything carrying
/// userinfo, path, query, or fragment (F-LEAK-01).
fn redact_netloc(netloc: &str) -> String {
    if netloc.contains(['@', '/', '?', '#', '\\']) || netloc.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        "<redacted>".to_string()
    } else {
        netloc.to_string()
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
