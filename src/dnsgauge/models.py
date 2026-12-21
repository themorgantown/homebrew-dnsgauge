"""Dataclasses, constants and the built-in resolver list."""

from __future__ import annotations

import importlib.metadata
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path


def detect_version() -> str:
    try:
        return importlib.metadata.version("dnsgauge")
    except importlib.metadata.PackageNotFoundError:
        pass
    # Source checkout without an install: read the version from pyproject.toml.
    pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    if pyproject_path.exists():
        contents = pyproject_path.read_text()
        if sys.version_info >= (3, 11):
            import tomllib

            return str(tomllib.loads(contents)["project"]["version"])
        match = re.search(r'^version\s*=\s*"([^"]+)"', contents, re.MULTILINE)
        if match:
            return match.group(1)
    return "0.0.0"


VERSION = detect_version()


DEFAULT_TIMEOUT = 2.5


DEFAULT_PASSES = 2


DEFAULT_EDNS_PAYLOAD = 1232


DEFAULT_DOMAINS_COUNT = 12


DEFAULT_QTYPES = "A,AAAA,HTTPS"


DEFAULT_PACE_MS = 40


DEFAULT_WORKERS = 4


DEFAULT_MAX_CONSECUTIVE_FAILURES = 5


PROTOCOLS = ("UDP", "DoH", "DoT", "DoH3", "DoQ")


ENCRYPTED_PROTOCOLS = ("DoH", "DoT", "DoH3", "DoQ")


QUIC_PROTOCOLS = ("DoH3", "DoQ")  # need aioquic: pip install 'dnsgauge[quic]'


PUBLIC_POSITIVE_DOMAINS = [
    "google.com",
    "youtube.com",
    "wikipedia.org",
    "github.com",
    "reddit.com",
    "amazon.com",
    "apple.com",
    "microsoft.com",
    "cloudflare.com",
    "netflix.com",
    "bbc.com",
    "fastly.com",
    "nytimes.com",
    "openai.com",
    "spotify.com",
    "vercel.com",
    "archive.org",
    "ubuntu.com",
    "mozilla.org",
    "example.com",
]


@dataclass(frozen=True)
class ResolverProfile:
    resolver_id: str
    provider: str
    protocol: str  # one of PROTOCOLS
    endpoint: str
    family: str = "auto"
    is_current: bool = False
    source: str = "default"
    bootstrap_ms: float | None = None
    bootstrap_families: tuple[str, ...] = ()
    policy: str = (
        "unknown"  # unfiltered, malware, adblock or unknown; filtering resolvers may block names a baseline resolves
    )


DEFAULT_RESOLVERS: list[ResolverProfile] = [
    ResolverProfile("cloudflare-udp-v4", "Cloudflare", "UDP", "1.1.1.1", "ipv4", policy="unfiltered"),
    ResolverProfile("cloudflare-udp-v6", "Cloudflare", "UDP", "2606:4700:4700::1111", "ipv6", policy="unfiltered"),
    ResolverProfile("cloudflare-doh", "Cloudflare", "DoH", "https://cloudflare-dns.com/dns-query", policy="unfiltered"),
    ResolverProfile("google-udp-v4", "Google", "UDP", "8.8.8.8", "ipv4", policy="unfiltered"),
    ResolverProfile("google-udp-v6", "Google", "UDP", "2001:4860:4860::8888", "ipv6", policy="unfiltered"),
    ResolverProfile("google-doh", "Google", "DoH", "https://dns.google/dns-query", policy="unfiltered"),
    ResolverProfile("quad9-udp-v4", "Quad9", "UDP", "9.9.9.9", "ipv4", policy="malware"),
    ResolverProfile("quad9-udp-v6", "Quad9", "UDP", "2620:fe::fe", "ipv6", policy="malware"),
    ResolverProfile("quad9-doh", "Quad9", "DoH", "https://dns.quad9.net/dns-query", policy="malware"),
    ResolverProfile("adguard-udp-v4", "AdGuard", "UDP", "94.140.14.14", "ipv4", policy="adblock"),
    ResolverProfile("adguard-udp-v6", "AdGuard", "UDP", "2a10:50c0::ad1:ff", "ipv6", policy="adblock"),
    ResolverProfile("adguard-doh", "AdGuard", "DoH", "https://dns.adguard-dns.com/dns-query", policy="adblock"),
    ResolverProfile("opendns-udp-v4", "OpenDNS", "UDP", "208.67.222.222", "ipv4", policy="malware"),
    ResolverProfile("opendns-udp-v6", "OpenDNS", "UDP", "2620:119:35::35", "ipv6", policy="malware"),
    # Anonymous NextDNS (no profile ID, so no filtering); add yours with --doh https://dns.nextdns.io/<id>.
    ResolverProfile("nextdns-udp-v4", "NextDNS", "UDP", "45.90.28.0", "ipv4", policy="unfiltered"),
    ResolverProfile("nextdns-udp-v6", "NextDNS", "UDP", "2a07:a8c0::", "ipv6", policy="unfiltered"),
    ResolverProfile("nextdns-doh", "NextDNS", "DoH", "https://dns.nextdns.io/dns-query", policy="unfiltered"),
    # Encrypted transports, listed only where the provider serves them (checked 2026-12).
    # cloudflare-dns.com resolves to DoH-only front ends; DoT is served on 1.1.1.1.
    ResolverProfile("cloudflare-dot", "Cloudflare", "DoT", "tls://one.one.one.one", policy="unfiltered"),
    ResolverProfile("google-dot", "Google", "DoT", "tls://dns.google", policy="unfiltered"),
    ResolverProfile("quad9-dot", "Quad9", "DoT", "tls://dns.quad9.net", policy="malware"),
    ResolverProfile("adguard-dot", "AdGuard", "DoT", "tls://dns.adguard-dns.com", policy="adblock"),
    ResolverProfile("opendns-dot", "OpenDNS", "DoT", "tls://dns.opendns.com", policy="malware"),
    ResolverProfile("nextdns-dot", "NextDNS", "DoT", "tls://dns.nextdns.io", policy="unfiltered"),
    ResolverProfile(
        "cloudflare-doh3", "Cloudflare", "DoH3", "https://cloudflare-dns.com/dns-query", policy="unfiltered"
    ),
    ResolverProfile("google-doh3", "Google", "DoH3", "https://dns.google/dns-query", policy="unfiltered"),
    ResolverProfile("quad9-doh3", "Quad9", "DoH3", "https://dns.quad9.net/dns-query", policy="malware"),
    ResolverProfile("adguard-doh3", "AdGuard", "DoH3", "https://dns.adguard-dns.com/dns-query", policy="adblock"),
    ResolverProfile("nextdns-doh3", "NextDNS", "DoH3", "https://dns.nextdns.io/dns-query", policy="unfiltered"),
    ResolverProfile("quad9-doq", "Quad9", "DoQ", "quic://dns.quad9.net", policy="malware"),
    ResolverProfile("adguard-doq", "AdGuard", "DoQ", "quic://dns.adguard-dns.com", policy="adblock"),
    ResolverProfile("nextdns-doq", "NextDNS", "DoQ", "quic://dns.nextdns.io", policy="unfiltered"),
]


FILTERING_POLICIES = {"malware", "adblock"}


DEFAULT_BASELINE_IDS = ("current", "cloudflare-udp-v4", "google-udp-v4")


@dataclass
class WorkloadEntry:
    domain: str
    qtypes: list[tuple[str, int]]
    expectation: str  # positive or nxdomain
    source: str


@dataclass
class SystemResolver:
    nameserver: str
    family: str
    interface: str = ""
    source: str = ""
    is_current: bool = True


@dataclass
class SystemState:
    os_name: str
    active_interface: str = ""
    resolvers: list[SystemResolver] = field(default_factory=list)
    search_domains: list[str] = field(default_factory=list)
    local_stub: bool = False
    split_dns: bool = False
    vpn_detected: bool = False
    notes: list[str] = field(default_factory=list)


@dataclass
class Measurement:
    resolver_id: str
    provider: str
    protocol: str
    endpoint: str
    domain: str
    qtype: str
    pass_index: int
    pass_label: str
    expectation: str
    latency_ms: float | None
    transport_ok: bool
    semantic_kind: str  # ok, nxdomain, servfail, timeout, http_err, parse_err, other
    resp_bytes: int
    answer_count: int = 0
    answer_fingerprint: str = ""
    trunc: bool = False
    tcp_fallback: bool = False
    http_version: str = ""
    correctness: str = "unchecked"
    baseline_kind: str = ""
    bootstrap_ms: float | None = None
    reconnected: bool = False  # the kept-open session had dropped and was reopened for this query
    policy: str = "unknown"


@dataclass
class AggregateMetrics:
    n: int
    transport_success_pct: float
    semantic_success_pct: float
    correctness_pct: float
    suspicious_pct: float
    timeout_pct: float
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None
    jitter_ms: float | None
    nx_rewrite_pct: float
    empty_answer_pct: float
    servfail_pct: float
    trunc_pct: float
    tcpfb_pct: float
    http_err_pct: float
    parse_err_pct: float
    filtered_pct: float = (
        0.0  # blocked or NXDOMAIN answers from a filtering resolver where a baseline resolved the name
    )


@dataclass
class ResolverStats:
    setup_ms: float | None = None  # priming query, handshake included; encrypted transports only
    reconnects: int = 0
    circuit_failures: int = 0  # consecutive failures that opened the circuit breaker; 0 = closed
    dnssec_validating: bool | None = None  # True: SERVFAIL on dnssec-failed.org; None: not probed or inconclusive


@dataclass
class ResolverResult:
    profile: ResolverProfile
    overall: AggregateMetrics
    cold: AggregateMetrics
    warm: AggregateMetrics
    score: float
    reasons: list[str]
    caveats: list[str]
    stats: ResolverStats = field(default_factory=ResolverStats)


@dataclass
class Recommendation:
    winner: ResolverResult | None
    confidence: str
    reasons: list[str]
    caveats: list[str]
    switch_target_os: str
    keep_current: bool = False  # the current resolver is good enough; no switch steps
