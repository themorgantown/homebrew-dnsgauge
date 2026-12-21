#!/usr/bin/env python3
"""
DNSgauge: client-oriented DNS resolver evaluator.

Default behavior is recommendation-oriented:
  dnsgauge
  dnsgauge recommend
  dnsgauge bench --format json
  dnsgauge inspect
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import importlib.metadata
import ipaddress
import json
import os
import platform
import random
import re
import shutil
import socket
import sqlite3
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import httpx
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.quic
import dns.rdatatype
import dns.rcode
import dns.resolver


def detect_version() -> str:
    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    if pyproject_path.exists():
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_path.read_text(), re.MULTILINE)
        if match:
            return match.group(1)
    try:
        return importlib.metadata.version("dnsgauge")
    except importlib.metadata.PackageNotFoundError:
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
    policy: str = "unknown"  # unfiltered, malware, adblock or unknown; filtering resolvers may block names a baseline resolves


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
    ResolverProfile("cloudflare-doh3", "Cloudflare", "DoH3", "https://cloudflare-dns.com/dns-query", policy="unfiltered"),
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
    filtered_pct: float = 0.0  # blocked or NXDOMAIN answers from a filtering resolver where a baseline resolved the name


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


def percentile(sorted_vals: list[float], p: float) -> float | None:
    if not sorted_vals:
        return None
    if p <= 0:
        return sorted_vals[0]
    if p >= 100:
        return sorted_vals[-1]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    d0 = sorted_vals[f] * (c - k)
    d1 = sorted_vals[c] * (k - f)
    return d0 + d1


def fmt_ms(value: float | None) -> str:
    return "—" if value is None else f"{value:.0f}"


def fmt_pct(value: float | None) -> str:
    return "—" if value is None else f"{value:.0f}%"


def make_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))

    def fmt_row(row: Iterable[str]) -> str:
        return "  ".join(cell.ljust(widths[idx]) for idx, cell in enumerate(row))

    lines = [fmt_row(headers), fmt_row(["-" * width for width in widths])]
    lines.extend(fmt_row(row) for row in rows)
    return "\n".join(lines)


def run_command(command: Sequence[str], timeout: float = 3.0) -> str:
    try:
        cp = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except Exception:
        return ""
    return cp.stdout.strip()


def _scutil_blocks(text: str) -> list[tuple[str, list[str]]]:
    """Resolver blocks of one scutil section that list at least one nameserver."""
    found = []
    for block in re.split(r"\n(?=resolver #\d+)", text):
        nameservers = re.findall(r"nameserver\[[0-9]+\]\s*:\s*(\S+)", block)
        if "resolver #" in block and nameservers:
            found.append((block, nameservers))
    return found


def _scutil_interface(block: str) -> str:
    match = re.search(r"if_index\s*:\s*\d+\s+\(([^)]+)\)", block)
    return match.group(1) if match else ""


def is_vpn_interface(name: str, os_name: str) -> bool:
    name = name.lower()
    if os_name == "windows":  # aliases are free-form names such as "Work VPN"
        return any(word in name for word in ("vpn", "wireguard", "tailscale", "openvpn", "tap", "zerotier"))
    return name.startswith(("utun", "ipsec", "ppp", "tun", "tap", "wg", "tailscale", "zt"))


def parse_scutil_dns(output: str) -> SystemState:
    state = SystemState(os_name="macos")
    if not output:
        return state
    main_text, _, scoped_text = output.partition("DNS configuration (for scoped queries)")
    scoped = _scutil_blocks(scoped_text)
    # General blocks only: domain-specific, supplemental and mdns blocks are not the default resolver.
    general = []
    for block, nameservers in _scutil_blocks(main_text):
        if "mdns" in block:  # present on every Mac; not split DNS
            continue
        if re.search(r"^\s*domain\s*:", block, re.MULTILINE) or "Supplemental" in block:
            state.split_dns = True
        else:
            general.append((block, nameservers))
    interface_by_nameserver: dict[str, str] = {}
    for block, nameservers in scoped:
        for nameserver in nameservers:
            interface_by_nameserver.setdefault(nameserver, _scutil_interface(block))
    fallback_interface = _scutil_interface(scoped[0][0]) if scoped else ""
    seen: set[str] = set()
    for block, nameservers in general or scoped:
        for search in re.findall(r"search domain\[[0-9]+\]\s*:\s*(\S+)", block):
            if search not in state.search_domains:
                state.search_domains.append(search)
        for nameserver in nameservers:
            if nameserver in seen:
                continue
            seen.add(nameserver)
            interface = interface_by_nameserver.get(nameserver) or fallback_interface
            if interface and not state.active_interface:
                state.active_interface = interface
            family = "ipv6" if ":" in nameserver else "ipv4"
            state.resolvers.append(SystemResolver(nameserver, family, interface, "scutil"))
            if nameserver.startswith("127.") or nameserver == "::1":
                state.local_stub = True
    state.vpn_detected = any(is_vpn_interface(r.interface, state.os_name) for r in state.resolvers)
    return state


def _ip_token(token: str) -> str | None:
    """Strip '#sni' and '%scope' suffixes; None when the token is not an IP address."""
    token = token.split("#", 1)[0].split("%", 1)[0]
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return None
    return token


def parse_resolvectl_status(output: str) -> SystemState:
    state = SystemState(os_name="linux")
    if not output:
        return state
    current_interface = ""
    in_servers = False  # previous line was 'DNS Servers:', so indented bare lines continue it

    def add_servers(value: str) -> None:
        for token in value.split():
            nameserver = _ip_token(token)
            if nameserver is None:
                continue
            if any(r.nameserver == nameserver and r.interface == current_interface for r in state.resolvers):
                continue
            family = "ipv6" if ":" in nameserver else "ipv4"
            state.resolvers.append(SystemResolver(nameserver, family, current_interface, "resolvectl"))
            if nameserver.startswith("127.") or nameserver == "::1":
                state.local_stub = True

    for line in output.splitlines():
        line = line.rstrip()
        link_match = re.match(r"Link\s+\d+\s+\(([^)]+)\)", line.strip())
        if link_match:
            in_servers = False
            current_interface = link_match.group(1)
            if not state.active_interface:
                state.active_interface = current_interface
            continue
        has_key = re.match(r"\s*[A-Za-z][A-Za-z ]*:(\s|$)", line) is not None
        if in_servers and line[:1].isspace() and line.strip() and not has_key:
            add_servers(line)
            continue
        in_servers = False
        key = line.split(":", 1)[0].strip() if has_key else ""
        # Exact keys: "Fallback DNS Servers" are systemd built-ins, not configured resolvers.
        if key == "Current DNS Server":
            add_servers(line.split(":", 1)[1])
        elif key == "DNS Servers":
            add_servers(line.split(":", 1)[1])
            in_servers = True
        elif key in {"DNS Domain", "DNS Domains"}:
            for domain in line.split(":", 1)[1].split():
                if domain != "~." and domain not in state.search_domains:
                    state.search_domains.append(domain)
                if domain.startswith("~") and domain != "~.":  # "~." is the default route, not a split
                    state.split_dns = True
    state.vpn_detected = any(is_vpn_interface(r.interface, state.os_name) for r in state.resolvers)
    return state


def parse_resolv_conf(contents: str) -> list[SystemResolver]:
    resolvers: list[SystemResolver] = []
    for line in contents.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "nameserver":  # also skips '#'/';' comment lines
            continue
        nameserver = parts[1]
        family = "ipv6" if ":" in nameserver else "ipv4"
        resolvers.append(SystemResolver(nameserver, family, "", "/etc/resolv.conf"))
    return resolvers


def parse_windows_dns_json(contents: str) -> SystemState:
    state = SystemState(os_name="windows")
    if not contents:
        return state
    try:
        payload = json.loads(contents)
    except json.JSONDecodeError:
        return state
    if isinstance(payload, dict):
        payload = [payload]
    for item in payload:
        interface = item.get("InterfaceAlias", "")
        if item.get("AddressFamily") in (2, "IPv4"):
            family = "ipv4"
        else:
            family = "ipv6"
        if interface and not state.active_interface:
            state.active_interface = interface
        for nameserver in item.get("ServerAddresses", []) or []:
            state.resolvers.append(SystemResolver(nameserver, family, interface, "powershell"))
            if nameserver.startswith("127.") or nameserver == "::1":
                state.local_stub = True
    state.vpn_detected = any(is_vpn_interface(r.interface, state.os_name) for r in state.resolvers)
    return state


def discover_system_state() -> SystemState:
    system = platform.system().lower()
    if system == "darwin":
        state = parse_scutil_dns(run_command(["scutil", "--dns"]))
    elif system == "linux":
        status = run_command(["resolvectl", "status"])
        state = parse_resolvectl_status(status)
        if not state.resolvers:
            resolv_conf = Path("/etc/resolv.conf")
            state = SystemState(os_name="linux", resolvers=parse_resolv_conf(resolv_conf.read_text() if resolv_conf.exists() else ""))
    elif system == "windows":
        ps = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-DnsClientServerAddress | Select-Object InterfaceAlias,AddressFamily,ServerAddresses | ConvertTo-Json -Depth 4",
            ],
            timeout=5.0,
        )
        state = parse_windows_dns_json(ps)
    else:
        state = SystemState(os_name=system or "unknown")

    if not state.resolvers:
        try:
            default_resolver = dns.resolver.get_default_resolver()
            for nameserver in default_resolver.nameservers:
                family = "ipv6" if ":" in nameserver else "ipv4"
                state.resolvers.append(SystemResolver(nameserver, family, state.active_interface, "dnspython"))
        except Exception:
            pass

    notes: list[str] = []
    if state.local_stub:
        notes.append("local stub/cache detected")
    if state.split_dns:
        notes.append("split DNS detected")
    if state.vpn_detected:
        notes.append("VPN interface detected")
    state.notes = notes
    return state


def qtype_from_label(label: str) -> int | None:
    label = label.upper()
    if label == "A":
        return int(dns.rdatatype.A)
    if label == "AAAA":
        return int(dns.rdatatype.AAAA)
    if label == "HTTPS":
        return int(getattr(dns.rdatatype, "HTTPS", 65))
    if label == "SVCB":
        return int(getattr(dns.rdatatype, "SVCB", 64))
    if label == "MX":
        return int(dns.rdatatype.MX)
    if label == "TXT":
        return int(dns.rdatatype.TXT)
    attr = getattr(dns.rdatatype, label, None)
    return int(attr) if attr is not None else None


def parse_qtypes(csv_value: str) -> list[tuple[str, int]]:
    parsed: list[tuple[str, int]] = []
    for token in [part.strip().upper() for part in csv_value.split(",") if part.strip()]:
        qtype_value = qtype_from_label(token)
        if qtype_value is None:
            raise ValueError(f"unknown query type: {token}")
        parsed.append((token, qtype_value))
    return parsed or [("A", int(dns.rdatatype.A))]


def normalize_domain(domain: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    return domain


NON_PUBLIC_SUFFIXES = ("local", "lan", "internal", "home.arpa", "localdomain", "localhost")


def clean_hostname(domain: str, public_only: bool = False) -> str | None:
    """Normalized hostname, or None when unusable. public_only also drops local/internal suffixes."""
    domain = normalize_domain(domain)
    if "." not in domain:
        return None
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass
    try:
        dns.name.from_text(domain)
    except dns.exception.DNSException:
        return None
    if public_only and any(domain == s or domain.endswith("." + s) for s in NON_PUBLIC_SUFFIXES):
        return None
    return domain


def extract_hostnames_from_text(text: str, limit: int = 100) -> list[str]:
    hosts: list[str] = []
    seen = set()
    for match in re.finditer(r"https?://([^/\s:]+)", text):
        host = clean_hostname(match.group(1), public_only=True)
        if host is None or host in seen:
            continue
        seen.add(host)
        hosts.append(host)
        if len(hosts) >= limit:
            break
    return hosts


def browser_history_candidates() -> list[tuple[str, str, str]]:
    home = Path.home()
    system = platform.system().lower()
    candidates: list[tuple[str, str, str]] = []
    if system == "darwin":
        candidates.extend(
            [
                ("chrome", str(home / "Library/Application Support/Google/Chrome/Default/History"), "chrome"),
                ("edge", str(home / "Library/Application Support/Microsoft Edge/Default/History"), "chrome"),
                ("brave", str(home / "Library/Application Support/BraveSoftware/Brave-Browser/Default/History"), "chrome"),
                ("safari", str(home / "Library/Safari/History.db"), "safari"),
            ]
        )
        candidates.extend((f"firefox:{p.name}", str(p / "places.sqlite"), "firefox") for p in (home / "Library/Application Support/Firefox/Profiles").glob("*"))
    elif system == "windows":
        local = Path(os.environ.get("LOCALAPPDATA", ""))
        roaming = Path(os.environ.get("APPDATA", ""))
        candidates.extend(
            [
                ("chrome", str(local / "Google/Chrome/User Data/Default/History"), "chrome"),
                ("edge", str(local / "Microsoft/Edge/User Data/Default/History"), "chrome"),
            ]
        )
        candidates.extend((f"firefox:{p.name}", str(p / "places.sqlite"), "firefox") for p in (roaming / "Mozilla/Firefox/Profiles").glob("*.default*"))
    else:
        candidates.extend(
            [
                ("chrome", str(home / ".config/google-chrome/Default/History"), "chrome"),
                ("chromium", str(home / ".config/chromium/Default/History"), "chrome"),
            ]
        )
        candidates.extend((f"firefox:{p.name}", str(p / "places.sqlite"), "firefox") for p in (home / ".mozilla/firefox").glob("*.default*"))
    return candidates


def read_sqlite_hosts(path: str, browser_kind: str, limit: int = 100) -> list[str]:
    source = Path(path)
    if not source.exists():
        return []
    hosts: list[str] = []
    tmpdir = tempfile.mkdtemp(prefix="dnsgauge-")
    copied = Path(tmpdir) / source.name
    try:
        shutil.copy2(source, copied)
        conn = sqlite3.connect(str(copied))
        cur = conn.cursor()
        if browser_kind == "chrome":
            cur.execute("SELECT url FROM urls ORDER BY last_visit_time DESC LIMIT ?", (limit * 3,))
            rows = [row[0] for row in cur.fetchall()]
        elif browser_kind == "safari":
            cur.execute(
                """
                SELECT history_items.url
                FROM history_items
                JOIN history_visits ON history_visits.history_item = history_items.id
                ORDER BY history_visits.visit_time DESC
                LIMIT ?
                """,
                (limit * 3,),
            )
            rows = [row[0] for row in cur.fetchall()]
        else:
            cur.execute("SELECT url FROM moz_places ORDER BY last_visit_date DESC LIMIT ?", (limit * 3,))
            rows = [row[0] for row in cur.fetchall()]
        conn.close()
        seen = set()
        for url in rows:
            host = clean_hostname(urlparse(url).hostname or "", public_only=True)
            if host is None or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
            if len(hosts) >= limit:
                break
        return hosts
    except Exception:
        return []
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def load_browser_domains(limit: int = 30) -> list[str]:
    hosts: list[str] = []
    seen = set()
    for _, path, browser_kind in browser_history_candidates():
        for host in read_sqlite_hosts(path, browser_kind, limit=limit):
            if host not in seen:
                seen.add(host)
                hosts.append(host)
                if len(hosts) >= limit:
                    return hosts
    return hosts


def load_system_cache_domains(limit: int = 30) -> list[str]:
    system = platform.system().lower()
    if system == "darwin":
        text = run_command(["dscacheutil", "-cachedump", "-entries", "Host"], timeout=5.0)
        return extract_hostnames_from_text(text.replace("name: ", "http://"), limit=limit)
    if system == "windows":
        text = run_command(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-DnsClientCache | Select-Object -ExpandProperty Entry",
            ],
            timeout=5.0,
        )
        hosts = []
        seen = set()
        for line in text.splitlines():
            host = clean_hostname(line, public_only=True)
            if host is None or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
            if len(hosts) >= limit:
                break
        return hosts
    text = run_command(["journalctl", "--no-pager", "-u", "systemd-resolved", "-n", "200"], timeout=5.0)
    return extract_hostnames_from_text(text.replace(" cache ", " http://"), limit=limit)


def load_domains_file(path: str, limit: int) -> list[str]:
    domains: list[str] = []
    seen = set()
    for line in Path(path).read_text().splitlines():
        tokens = line.split("#", 1)[0].split()
        domain = clean_hostname(tokens[0]) if tokens else None
        if domain is None or domain in seen:
            continue
        seen.add(domain)
        domains.append(domain)
        if len(domains) >= limit:
            break
    return domains


def build_workload(
    workload_mode: str,
    domains_file: str | None,
    qtypes: list[tuple[str, int]],
    limit: int,
    seed: int | None,
) -> tuple[list[WorkloadEntry], dict[str, Any]]:
    rng = random.Random(seed)
    source = workload_mode
    if workload_mode == "auto":
        browser_domains = load_browser_domains(limit=limit)
        if browser_domains:
            source = "browser"
            domains = browser_domains
        else:
            source = "public"
            domains = PUBLIC_POSITIVE_DOMAINS[:]
    elif workload_mode == "browser":
        domains = load_browser_domains(limit=limit)
        source = "browser"
    elif workload_mode == "system":
        domains = load_system_cache_domains(limit=limit)
        source = "system"
    elif workload_mode == "file":
        if not domains_file:
            raise ValueError("--domains-file is required when --workload file is used")
        domains = load_domains_file(domains_file, limit=limit)
        source = "file"
    else:
        domains = PUBLIC_POSITIVE_DOMAINS[:]
        source = "public"

    if domains_file and workload_mode != "file":
        domains = load_domains_file(domains_file, limit=limit)
        source = "file"

    if not domains:
        domains = PUBLIC_POSITIVE_DOMAINS[:]
        source = "public-fallback"

    domains = [d for d in (clean_hostname(d) for d in domains) if d]
    domains = list(dict.fromkeys(domains))
    rng.shuffle(domains)
    positive_domains = domains[: max(3, min(limit, len(domains)))]

    entries: list[WorkloadEntry] = [
        WorkloadEntry(domain=domain, qtypes=qtypes, expectation="positive", source=source)
        for domain in positive_domains
    ]

    nxdomain_qtypes = [(label, value) for label, value in qtypes if label in {"A", "AAAA", "HTTPS", "SVCB"}]
    if not nxdomain_qtypes:
        nxdomain_qtypes = [qtypes[0]]
    nxdomain_count = min(3, max(1, len(positive_domains) // 4))
    for idx in range(nxdomain_count):
        token = hashlib.sha1(f"{seed}-{idx}-{source}".encode()).hexdigest()[:10]
        entries.append(
            WorkloadEntry(
                domain=f"dnsgauge-{token}.invalid",
                qtypes=nxdomain_qtypes,
                expectation="nxdomain",
                source="controlled-nxdomain",
            )
        )

    meta = {
        "requested_mode": workload_mode,
        "selected_source": source,
        "positive_domains": len(positive_domains),
        "nxdomain_cases": nxdomain_count,
    }
    return entries, meta


def family_from_endpoint(endpoint: str) -> str:
    return "ipv6" if ":" in endpoint and not endpoint.startswith("http") else "ipv4"


def has_ipv6_route() -> bool:
    # A real query: a host can have an IPv6 route that delivers nothing.
    try:
        dns.query.udp(dns.message.make_query(".", "NS"), "2606:4700:4700::1111", timeout=1.0)
    except Exception:
        return False
    return True


def build_resolvers(
    system_state: SystemState,
    include_current: bool,
    custom_udp: list[str],
    custom_doh: list[str],
    family_mode: str,
    protocols: Sequence[str] = PROTOCOLS,
    custom_dot: Sequence[str] = (),
    custom_doh3: Sequence[str] = (),
    custom_doq: Sequence[str] = (),
) -> list[ResolverProfile]:
    resolvers: list[ResolverProfile] = []
    seen = set()

    def include_family(profile_family: str) -> bool:
        if family_mode in {"auto", "both"}:
            return True
        if profile_family == "auto":
            return True
        return family_mode == profile_family

    if include_current:
        for idx, resolver in enumerate(system_state.resolvers):
            profile = ResolverProfile(
                resolver_id=f"current-{idx + 1}",
                provider="Current Resolver",
                protocol="UDP",
                endpoint=resolver.nameserver,
                family=resolver.family,
                is_current=True,
                source="system",
            )
            if include_family(profile.family) and ("UDP", profile.endpoint) not in seen:
                seen.add(("UDP", profile.endpoint))
                resolvers.append(profile)

    skip_ipv6_defaults = family_mode == "auto" and not has_ipv6_route()
    for profile in DEFAULT_RESOLVERS:
        if skip_ipv6_defaults and profile.family == "ipv6":
            continue
        key = (profile.protocol, profile.endpoint)
        if include_family(profile.family) and key not in seen:
            seen.add(key)
            resolvers.append(profile)

    for idx, endpoint in enumerate(custom_udp):
        family = family_from_endpoint(endpoint)
        if include_family(family) and ("UDP", endpoint) not in seen:
            seen.add(("UDP", endpoint))
            resolvers.append(
                ResolverProfile(
                    resolver_id=f"custom-udp-{idx + 1}",
                    provider="Custom",
                    protocol="UDP",
                    endpoint=endpoint,
                    family=family,
                    source="custom",
                )
            )

    for protocol, endpoints in (("DoH", custom_doh), ("DoT", custom_dot), ("DoH3", custom_doh3), ("DoQ", custom_doq)):
        for idx, endpoint in enumerate(endpoints):
            if (protocol, endpoint) not in seen:
                seen.add((protocol, endpoint))
                resolvers.append(
                    ResolverProfile(
                        resolver_id=f"custom-{protocol.lower()}-{idx + 1}",
                        provider="Custom",
                        protocol=protocol,
                        endpoint=endpoint,
                        family="auto",
                        source="custom",
                    )
                )
    if family_mode in {"ipv4", "ipv6"}:
        # Encrypted transports pick their socket family from the profile, so "auto" has to be pinned.
        resolvers = [replace(profile, family=family_mode) if profile.family == "auto" else profile for profile in resolvers]
    return [profile for profile in resolvers if profile.protocol in protocols]


PROVIDER_NAMES = sorted({profile.provider.lower() for profile in DEFAULT_RESOLVERS} | {"current", "custom"})


def filter_providers(resolvers: list[ResolverProfile], names: Sequence[str] | None) -> list[ResolverProfile]:
    if not names:
        return resolvers
    return [r for r in resolvers if r.provider.lower() in names or (r.is_current and "current" in names)]


def measure_doh_bootstrap(profile: ResolverProfile, family_mode: str) -> tuple[float | None, tuple[str, ...]]:
    if profile.protocol not in ENCRYPTED_PROTOCOLS:
        return None, ()
    host = urlparse(profile.endpoint).hostname
    if not host:
        return None, ()
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None, (f"ipv{literal.version}",)
    resolver = dns.resolver.Resolver()
    start = time.perf_counter()
    families: list[str] = []
    for family, rdtype in (("ipv4", "A"), ("ipv6", "AAAA")):
        if family_mode not in {"auto", "both", family}:
            continue
        try:
            if resolver.resolve(host, rdtype):
                families.append(family)
        except Exception:
            pass
    elapsed = (time.perf_counter() - start) * 1000.0
    return elapsed, tuple(sorted(set(families)))


def apply_bootstrap_measurements(
    resolvers: list[ResolverProfile],
    bootstrap_mode: str,
    family_mode: str,
) -> list[ResolverProfile]:
    updated: list[ResolverProfile] = []
    # One lookup per hostname: a repeat would time the cache, not the cold bootstrap.
    by_host: dict[str | None, tuple[float | None, tuple[str, ...]]] = {}
    for profile in resolvers:
        bootstrap_ms, families = (None, ())
        if profile.protocol in ENCRYPTED_PROTOCOLS and bootstrap_mode != "skip":
            host = urlparse(profile.endpoint).hostname
            if host not in by_host:
                by_host[host] = measure_doh_bootstrap(profile, family_mode)
            bootstrap_ms, families = by_host[host]
        family = profile.family
        if families and profile.family == "auto":
            if len(families) == 1:
                family = families[0]
            else:
                family = "dual"
        if family_mode in {"ipv4", "ipv6"} and profile.protocol in {"DoT", "DoH3", "DoQ"}:
            family = family_mode  # open_session dials only this family
        updated.append(
            replace(
                profile,
                family=family,
                bootstrap_ms=bootstrap_ms if bootstrap_mode in {"measure", "separate"} else None,
                bootstrap_families=families,
            )
        )
    if family_mode in {"ipv4", "ipv6"}:
        filtered: list[ResolverProfile] = []
        for profile in updated:
            if profile.protocol == "UDP" and profile.family != family_mode:
                continue
            if profile.protocol in ENCRYPTED_PROTOCOLS and profile.bootstrap_families and family_mode not in profile.bootstrap_families:
                continue
            filtered.append(profile)
        return filtered
    return updated


def make_dns_query(domain: str, qtype_int: int, edns_payload: int) -> dns.message.Message:
    message = dns.message.make_query(domain, qtype_int)
    message.use_edns(edns=0, payload=edns_payload)
    return message


SVCB_STABLE_PARAMS = ("MANDATORY", "ALPN", "NO_DEFAULT_ALPN", "PORT")


def _rdata_text(rdtype: int, item: Any) -> str:
    """HTTPS/SVCB hints and ECH vary with CDN geography, so only the stable parts are compared."""
    if rdtype not in (dns.rdatatype.HTTPS, dns.rdatatype.SVCB):
        return item.to_text()
    params = " ".join(
        f"{key.name}={'' if value is None else value.to_text()}"
        for key, value in sorted(item.params.items(), key=lambda pair: pair[0].name)
        if key.name in SVCB_STABLE_PARAMS
    )
    return f"{item.priority} {item.target} {params}".strip()


def fingerprint_response(message: dns.message.Message) -> tuple[str, int]:
    records: list[str] = []
    count = 0
    for rrset in message.answer:
        for item in rrset:
            count += 1
            records.append(f"{dns.rdatatype.to_text(rrset.rdtype)}:{_rdata_text(rrset.rdtype, item)}")
    records.sort()
    return "|".join(records), count


def semantic_kind_from_response(message: dns.message.Message) -> str:
    code = message.rcode()
    if code == dns.rcode.NOERROR:
        return "ok"
    if code == dns.rcode.NXDOMAIN:
        return "nxdomain"
    if code == dns.rcode.SERVFAIL:
        return "servfail"
    return "other"


def _measurement(profile: ResolverProfile, entry: WorkloadEntry, qtype_label: str, pass_index: int, **fields: Any) -> Measurement:
    return Measurement(
        resolver_id=profile.resolver_id,
        provider=profile.provider,
        protocol=profile.protocol,
        endpoint=profile.endpoint,
        domain=entry.domain,
        qtype=qtype_label,
        pass_index=pass_index,
        pass_label="cold" if pass_index == 1 else "warm",
        expectation=entry.expectation,
        bootstrap_ms=profile.bootstrap_ms,
        policy=profile.policy,
        **fields,
    )


def udp_query(
    profile: ResolverProfile,
    entry: WorkloadEntry,
    qtype_label: str,
    qtype_int: int,
    timeout: float,
    edns_payload: int,
    pass_index: int,
) -> Measurement:
    query = make_dns_query(entry.domain, qtype_int, edns_payload)
    make = functools.partial(_measurement, profile, entry, qtype_label, pass_index)
    start = time.perf_counter()
    try:
        response = dns.query.udp(query, profile.endpoint, timeout=timeout)
        end = time.perf_counter()
        trunc = bool(response.flags & dns.flags.TC)
        if trunc:
            try:
                response = dns.query.tcp(query, profile.endpoint, timeout=timeout)
                tcp_end = time.perf_counter()
                fingerprint, answer_count = fingerprint_response(response)
                return make(
                    latency_ms=(tcp_end - start) * 1000.0,  # includes the UDP leg
                    transport_ok=True,
                    semantic_kind=semantic_kind_from_response(response),
                    resp_bytes=len(response.to_wire()),
                    answer_count=answer_count,
                    answer_fingerprint=fingerprint,
                    trunc=True,
                    tcp_fallback=True,
                )
            except Exception:
                return make(
                    latency_ms=(time.perf_counter() - start) * 1000.0,
                    transport_ok=False,
                    semantic_kind="other",
                    resp_bytes=len(response.to_wire()),
                    trunc=True,
                    tcp_fallback=True,
                )
        fingerprint, answer_count = fingerprint_response(response)
        return make(
            latency_ms=(end - start) * 1000.0,
            transport_ok=True,
            semantic_kind=semantic_kind_from_response(response),
            resp_bytes=len(response.to_wire()),
            answer_count=answer_count,
            answer_fingerprint=fingerprint,
        )
    except dns.exception.Timeout:
        return make(latency_ms=None, transport_ok=False, semantic_kind="timeout", resp_bytes=0)
    except Exception:
        return make(latency_ms=None, transport_ok=False, semantic_kind="other", resp_bytes=0)


def doh_query(
    profile: ResolverProfile,
    entry: WorkloadEntry,
    qtype_label: str,
    qtype_int: int,
    timeout: float,
    edns_payload: int,
    client: httpx.Client | None,
    pass_index: int,
) -> Measurement:
    query = make_dns_query(entry.domain, qtype_int, edns_payload)
    make = functools.partial(_measurement, profile, entry, qtype_label, pass_index)
    headers = {
        "Content-Type": "application/dns-message",
        "Accept": "application/dns-message",
    }
    start = time.perf_counter()
    try:
        response = (client or httpx.Client(http2=True)).post(profile.endpoint, content=query.to_wire(), headers=headers, timeout=timeout)
        end = time.perf_counter()
        http_version = getattr(response, "http_version", "") or ""
        if response.status_code != 200:
            return make(
                latency_ms=(end - start) * 1000.0,
                transport_ok=False,
                semantic_kind="http_err",
                resp_bytes=len(response.content or b""),
                http_version=http_version,
            )
        dns_response = dns.message.from_wire(response.content)
        fingerprint, answer_count = fingerprint_response(dns_response)
        return make(
            latency_ms=(end - start) * 1000.0,
            transport_ok=True,
            semantic_kind=semantic_kind_from_response(dns_response),
            resp_bytes=len(response.content or b""),
            answer_count=answer_count,
            answer_fingerprint=fingerprint,
            http_version=http_version,
        )
    except httpx.TimeoutException:
        return make(latency_ms=None, transport_ok=False, semantic_kind="timeout", resp_bytes=0)
    except dns.exception.DNSException:
        return make(latency_ms=None, transport_ok=False, semantic_kind="parse_err", resp_bytes=0)
    except Exception:
        return make(latency_ms=None, transport_ok=False, semantic_kind="other", resp_bytes=0)


def open_session(profile: ResolverProfile, timeout: float) -> Any:
    """Connect to a DoT, DoH3 or DoQ server; the caller reuses it like the pooled DoH client."""
    parsed = urlparse(profile.endpoint)
    host = parsed.hostname or ""
    port = parsed.port or (443 if profile.protocol == "DoH3" else 853)
    family = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}.get(profile.family, socket.AF_UNSPEC)
    addresses = list(dict.fromkeys(info[4][0] for info in socket.getaddrinfo(host, port, family, socket.SOCK_STREAM if profile.protocol == "DoT" else socket.SOCK_DGRAM)))
    error: Exception = OSError(f"no addresses for {host}")
    if profile.protocol != "DoT" and addresses:
        # One handshake per address family, sharing --timeout, so a blocked server costs about one timeout.
        by_family: dict[bool, str] = {}
        for address in addresses:
            by_family.setdefault(":" in address, address)
        addresses = list(by_family.values())
        timeout /= len(addresses)
    for address in addresses:
        try:
            if profile.protocol == "DoT":
                context = ssl.create_default_context()
                context.set_alpn_protocols(["dot"])
                raw = socket.create_connection((address, port), timeout=timeout)
                try:
                    return context.wrap_socket(raw, server_hostname=host)
                except BaseException:
                    raw.close()
                    raise
            # SyncQuicManager has no close(); closing the connection is enough.
            manager = dns.quic.SyncQuicManager(server_name=host, h3=profile.protocol == "DoH3")
            connection = manager.connect(address, port)
            try:
                # connect() returns before the handshake; make_stream() waits for it, so a dead address fails here.
                connection.make_stream(timeout)
            except BaseException:
                connection.close()
                raise
            return connection, address
        except Exception as exc:  # includes dns.quic.UnexpectedEOF, which is not a DNSException
            error = exc
    raise error


def close_session(session: Any) -> None:
    try:
        (session[0] if isinstance(session, tuple) else session).close()
    except Exception:
        pass


def session_query(
    profile: ResolverProfile,
    entry: WorkloadEntry,
    qtype_label: str,
    qtype_int: int,
    timeout: float,
    edns_payload: int,
    sessions: dict[str, Any],
    pass_index: int,
    time_connect: bool = False,
) -> Measurement:
    """Latency covers only the attempt that succeeds; time_connect adds opening the session (the priming query)."""
    query = make_dns_query(entry.domain, qtype_int, edns_payload)
    make = functools.partial(_measurement, profile, entry, qtype_label, pass_index)
    http_version = "HTTP/3" if profile.protocol == "DoH3" else ""
    for attempt in range(2):
        reused = profile.resolver_id in sessions
        if attempt:
            make = functools.partial(make, reconnected=True)
        try:
            start = time.perf_counter()
            if not reused:
                sessions[profile.resolver_id] = open_session(profile, timeout)
                if not time_connect:
                    start = time.perf_counter()
            session = sessions[profile.resolver_id]
            if profile.protocol == "DoT":
                response = dns.query.tls(query, session.getpeername()[0], timeout=timeout, sock=session)
            elif profile.protocol == "DoQ":
                response = dns.query.quic(query, session[1], timeout=timeout, connection=session[0])
            else:
                # bootstrap_address stops dnspython from re-resolving the hostname on every query.
                response = dns.query.https(
                    query, profile.endpoint, timeout=timeout, session=session[0], bootstrap_address=session[1], http_version=dns.query.HTTPVersion.H3
                )
            break
        except (dns.exception.Timeout, TimeoutError):
            close_session(sessions.pop(profile.resolver_id, None))
            return make(latency_ms=None, transport_ok=False, semantic_kind="timeout", resp_bytes=0, http_version=http_version)
        except Exception as exc:
            close_session(sessions.pop(profile.resolver_id, None))
            # dnspython reports a non-2xx DoH3 reply as ValueError("... status code N"); the server answered, so no retry.
            http_error = isinstance(exc, ValueError) and "status code" in str(exc)
            # A reused connection the server closed while idle gets one fresh retry, as HTTP clients do.
            if reused and attempt == 0 and not http_error:
                continue
            kind = "http_err" if http_error else "parse_err" if isinstance(exc, dns.exception.FormError) else "other"
            return make(latency_ms=None, transport_ok=False, semantic_kind=kind, resp_bytes=0, http_version=http_version)
    end = time.perf_counter()
    fingerprint, answer_count = fingerprint_response(response)
    return make(
        latency_ms=(end - start) * 1000.0,
        transport_ok=True,
        semantic_kind=semantic_kind_from_response(response),
        resp_bytes=len(response.to_wire()),
        answer_count=answer_count,
        answer_fingerprint=fingerprint,
        http_version=http_version,
    )


def progress_line(done: int, total: int, avg_ms: float, eta_s: float) -> str:
    pct = int(done / total * 100) if total else 0
    return f"Progress {done}/{total} ({pct}%) | avg {avg_ms:.0f}ms | ETA {int(eta_s):02d}s"


def print_status(line: str) -> None:
    sys.stderr.write("\r" + line + " " * 8)
    sys.stderr.flush()


def resolver_tasks(
    resolver_id: str, workload: list[WorkloadEntry], passes: int, seed: int | None
) -> list[tuple[int, WorkloadEntry, tuple[str, int]]]:
    """One resolver's queries: pass by pass, each pass in its own order."""
    # Per-resolver order, so one provider's transports do not warm each other's cache by sweeping in step.
    rng = random.Random(None if seed is None else f"{seed}:{resolver_id}")
    tasks: list[tuple[int, WorkloadEntry, tuple[str, int]]] = []
    for pass_index in range(1, max(1, passes) + 1):
        batch = [(pass_index, entry, qtype) for entry in workload for qtype in entry.qtypes]
        rng.shuffle(batch)
        tasks.extend(batch)
    return tasks


def run_measurements(
    resolvers: list[ResolverProfile],
    workload: list[WorkloadEntry],
    passes: int,
    timeout: float,
    edns_payload: int,
    pace_ms: int,
    seed: int | None,
    show_progress: bool,
    family_mode: str = "auto",
    workers: int = DEFAULT_WORKERS,
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    stats: dict[str, ResolverStats] | None = None,
    dnssec_check: bool = True,
) -> list[Measurement]:
    """Run resolvers in parallel, each one's queries in sequence; results keep resolver then task order.

    stats, when given, is filled with each resolver's setup time, reconnects and circuit breaker state.
    """
    stats = {} if stats is None else stats
    plans = [(resolver, resolver_tasks(resolver.resolver_id, workload, passes, seed)) for resolver in resolvers]
    total = sum(len(tasks) for _, tasks in plans)
    parallel = max(1, min(workers, len(plans)))
    done = 0
    ema_ms: float | None = None
    lock = threading.Lock()
    stop = threading.Event()
    source_address = {"ipv4": "0.0.0.0", "ipv6": "::"}.get(family_mode)
    if source_address:
        # Binding the source address makes connects to the other family fail.
        doh_client = httpx.Client(transport=httpx.HTTPTransport(http2=True, verify=True, local_address=source_address))
    else:
        doh_client = httpx.Client(http2=True, verify=True)

    def advance(count: int, sample_ms: float | None = None) -> None:
        nonlocal done, ema_ms
        with lock:
            done += count
            if sample_ms is not None:
                ema_ms = sample_ms if ema_ms is None else (0.2 * sample_ms) + (0.8 * ema_ms)
            if show_progress:
                eta_s = (((ema_ms or 0.0) + pace_ms) / 1000.0) * (total - done) / parallel
                print_status(progress_line(done, total, ema_ms or 0.0, eta_s))

    def run_resolver(resolver: ResolverProfile, tasks: list[tuple[int, WorkloadEntry, tuple[str, int]]]) -> list[Measurement]:
        sessions: dict[str, Any] = {}  # owned by this thread
        state = stats[resolver.resolver_id] = ResolverStats()
        measurements: list[Measurement] = []
        failures = 0

        def query(pass_index: int, entry: WorkloadEntry, qtype: tuple[str, int], priming: bool = False) -> Measurement:
            label, value = qtype
            if resolver.protocol == "UDP":
                return udp_query(resolver, entry, label, value, timeout, edns_payload, pass_index)
            if resolver.protocol == "DoH":
                return doh_query(resolver, entry, label, value, timeout, edns_payload, doh_client, pass_index)
            return session_query(resolver, entry, label, value, timeout, edns_payload, sessions, pass_index, time_connect=priming)

        def pace() -> None:
            if pace_ms > 0:
                time.sleep(pace_ms / 1000.0)

        try:
            if resolver.protocol in ENCRYPTED_PROTOCOLS and tasks and not stop.is_set():
                # Pays for the handshake up front; not a measurement.
                priming = query(0, WorkloadEntry(".", [], "positive", "setup"), ("NS", int(dns.rdatatype.NS)), priming=True)
                state.setup_ms = priming.latency_ms if priming.transport_ok else None
                pace()
            for index, task in enumerate(tasks):
                if stop.is_set():
                    break
                measurement = query(*task)
                measurements.append(measurement)
                state.reconnects += measurement.reconnected
                advance(1, measurement.latency_ms if measurement.latency_ms is not None else timeout * 1000.0)
                pace()
                failures = 0 if measurement.transport_ok else failures + 1
                if max_consecutive_failures and failures >= max_consecutive_failures and index + 1 < len(tasks):
                    state.circuit_failures = failures
                    skipped = [
                        _measurement(
                            resolver, entry, qtype[0], pass_index, latency_ms=None, transport_ok=False, semantic_kind="skipped", resp_bytes=0
                        )
                        for pass_index, entry, qtype in tasks[index + 1 :]
                    ]
                    measurements.extend(skipped)
                    advance(len(skipped))
                    break
            if dnssec_check and not state.circuit_failures and not stop.is_set():
                # dnssec-failed.org is signed wrongly on purpose: only a validating resolver answers SERVFAIL. Not a measurement.
                probe = query(0, WorkloadEntry("dnssec-failed.org", [], "positive", "dnssec"), ("A", int(dns.rdatatype.A)))
                if probe.transport_ok:
                    state.dnssec_validating = {"servfail": True, "ok": False}.get(probe.semantic_kind)
        finally:
            for session in sessions.values():
                close_session(session)
        return measurements

    try:
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            try:
                futures = [pool.submit(run_resolver, *plan) for plan in plans]
                measurements = [measurement for future in futures for measurement in future.result()]
            except BaseException:
                stop.set()  # Ctrl-C: the pool waits for its threads, so tell them to quit
                raise
    finally:
        doh_client.close()
    if show_progress and total:
        sys.stderr.write("\n")
    return measurements


def choose_baseline_ids(
    requested: list[str],
    resolvers: list[ResolverProfile],
) -> list[str]:
    available_ids = {resolver.resolver_id for resolver in resolvers}
    # A provider name keeps meaning its UDP/DoH resolver (the last one wins); newer transports only fill gaps.
    # Within those, IPv6 sorts first so that adding it does not move a provider name off IPv4.
    by_legacy_last = sorted(resolvers, key=lambda resolver: (resolver.protocol in {"UDP", "DoH"}, resolver.family != "ipv6"))
    available_provider_keys = {resolver.provider.lower(): resolver.resolver_id for resolver in by_legacy_last}
    baseline_ids: list[str] = []
    for token in (requested or list(DEFAULT_BASELINE_IDS)):
        lower = token.lower()
        if lower == "current":
            baseline_ids.extend(resolver.resolver_id for resolver in resolvers if resolver.is_current)
        elif lower in available_ids:
            baseline_ids.append(lower)
        elif lower in available_provider_keys:
            baseline_ids.append(available_provider_keys[lower])
    unique = []
    seen = set()
    for baseline_id in baseline_ids:
        if baseline_id in available_ids and baseline_id not in seen:
            seen.add(baseline_id)
            unique.append(baseline_id)
    if not unique and not requested:
        # The default baselines are UDP; with --protocols excluding udp, fall back to the same providers' other transports.
        return choose_baseline_ids(["cloudflare", "google"], resolvers)
    return unique


CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _addresses(fingerprint: str, qtype: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    prefix = qtype + ":"
    addresses = []
    for record in fingerprint.split("|"):
        try:
            addresses.append(ipaddress.ip_address(record[len(prefix):])) if record.startswith(prefix) else None
        except ValueError:
            pass
    return addresses


def _is_sinkhole_address(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_unspecified or ip.is_loopback or ip.is_private or ip.is_link_local or (ip.version == 4 and ip in CGNAT)


def apply_correctness_validation(
    measurements: list[Measurement],
    baseline_ids: list[str],
) -> None:
    grouped: dict[tuple[int, str, str], list[Measurement]] = {}
    for measurement in measurements:
        key = (measurement.pass_index, measurement.domain, measurement.qtype)
        grouped.setdefault(key, []).append(measurement)

    for key, bucket in grouped.items():
        baselines = [m for m in bucket if m.resolver_id in baseline_ids and m.transport_ok]
        baseline_kind = ""
        baseline_fingerprints = {m.answer_fingerprint for m in baselines if m.answer_fingerprint}
        positive_baseline_answers = max((m.answer_count for m in baselines), default=0)
        # Private answers only count as a sinkhole when a baseline returned a public address: internal names resolve privately.
        baseline_public = key[2] in {"A", "AAAA"} and any(
            ip.is_global for m in baselines for ip in _addresses(m.answer_fingerprint, key[2])
        )
        if baselines:
            counts: dict[str, int] = {}
            for item in baselines:
                counts[item.semantic_kind] = counts.get(item.semantic_kind, 0) + 1
            baseline_kind = max(counts.items(), key=lambda pair: pair[1])[0]

        for measurement in bucket:
            measurement.baseline_kind = baseline_kind or measurement.expectation
            if not measurement.transport_ok:
                measurement.correctness = "transport_error"
                continue
            expected_kind = measurement.expectation
            if expected_kind == "positive" and baseline_kind:
                expected_kind = baseline_kind

            if expected_kind == "nxdomain":
                if measurement.semantic_kind == "nxdomain":
                    measurement.correctness = "match"
                elif measurement.semantic_kind == "ok":
                    measurement.correctness = "rewritten_nxdomain"
                else:
                    measurement.correctness = "mismatch"
                continue

            if expected_kind == "ok":
                if measurement.semantic_kind in {"nxdomain", "servfail"}:
                    measurement.correctness = "mismatch"
                elif measurement.semantic_kind != "ok":
                    measurement.correctness = "mismatch"
                elif positive_baseline_answers and measurement.answer_count == 0:
                    measurement.correctness = "empty_answer"
                elif baseline_public and (addrs := _addresses(measurement.answer_fingerprint, measurement.qtype)) and all(map(_is_sinkhole_address, addrs)):
                    measurement.correctness = "blocked"
                elif measurement.qtype in {"HTTPS", "SVCB"} and baseline_fingerprints and measurement.answer_fingerprint not in baseline_fingerprints:
                    measurement.correctness = "content_mismatch"
                else:
                    measurement.correctness = "match"
                continue

            if measurement.semantic_kind == expected_kind:
                measurement.correctness = "match"
            else:
                measurement.correctness = "unchecked"


def aggregate_metrics(measurements: list[Measurement]) -> AggregateMetrics:
    n = len(measurements)
    if n == 0:
        return AggregateMetrics(0, 0.0, 0.0, 0.0, 0.0, 0.0, None, None, None, None, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    latencies = sorted(m.latency_ms for m in measurements if m.transport_ok and m.latency_ms is not None)
    transport_success_pct = sum(1 for m in measurements if m.transport_ok) / n * 100.0
    semantic_success_pct = sum(1 for m in measurements if m.semantic_kind in {"ok", "nxdomain"}) / n * 100.0
    correctness_pct = sum(1 for m in measurements if m.correctness == "match") / n * 100.0
    # A filtering resolver (malware, adblock) answering blocked or NXDOMAIN for a name a baseline resolved is not "suspicious".
    filtered = [m for m in measurements if m.policy in FILTERING_POLICIES and (m.correctness == "blocked" or (m.correctness == "mismatch" and m.semantic_kind == "nxdomain"))]
    filtered_pct = len(filtered) / n * 100.0
    suspicious_pct = (sum(1 for m in measurements if m.correctness in {"rewritten_nxdomain", "content_mismatch", "mismatch", "blocked"}) - len(filtered)) / n * 100.0
    timeout_pct = sum(1 for m in measurements if m.semantic_kind == "timeout") / n * 100.0
    nx_rewrite_pct = sum(1 for m in measurements if m.correctness == "rewritten_nxdomain") / n * 100.0
    empty_answer_pct = sum(1 for m in measurements if m.correctness == "empty_answer") / n * 100.0
    servfail_pct = sum(1 for m in measurements if m.semantic_kind == "servfail") / n * 100.0
    trunc_pct = sum(1 for m in measurements if m.trunc) / n * 100.0
    tcpfb_pct = sum(1 for m in measurements if m.tcp_fallback) / n * 100.0
    http_err_pct = sum(1 for m in measurements if m.semantic_kind == "http_err") / n * 100.0
    parse_err_pct = sum(1 for m in measurements if m.semantic_kind == "parse_err") / n * 100.0
    jitter_ms = statistics.pstdev(latencies) if len(latencies) >= 2 else (0.0 if len(latencies) == 1 else None)

    return AggregateMetrics(
        n=n,
        transport_success_pct=transport_success_pct,
        semantic_success_pct=semantic_success_pct,
        correctness_pct=correctness_pct,
        suspicious_pct=suspicious_pct,
        timeout_pct=timeout_pct,
        p50_ms=percentile(latencies, 50),
        p95_ms=percentile(latencies, 95),
        p99_ms=percentile(latencies, 99),
        jitter_ms=jitter_ms,
        nx_rewrite_pct=nx_rewrite_pct,
        empty_answer_pct=empty_answer_pct,
        servfail_pct=servfail_pct,
        trunc_pct=trunc_pct,
        tcpfb_pct=tcpfb_pct,
        http_err_pct=http_err_pct,
        parse_err_pct=parse_err_pct,
        filtered_pct=filtered_pct,
    )


def compute_score(metrics: AggregateMetrics) -> float:
    if metrics.n == 0:
        return 0.0
    p95 = metrics.p95_ms if metrics.p95_ms is not None else 10_000.0
    p99 = metrics.p99_ms if metrics.p99_ms is not None else 10_000.0
    p50 = metrics.p50_ms if metrics.p50_ms is not None else 10_000.0
    jitter = metrics.jitter_ms if metrics.jitter_ms is not None else 10_000.0

    correctness_component = (metrics.correctness_pct / 100.0) * 50.0
    reliability_component = (metrics.transport_success_pct / 100.0) * 20.0
    semantic_component = (metrics.semantic_success_pct / 100.0) * 10.0
    tail_component = 12.0 * (50.0 / (p95 + 50.0))
    worst_tail_component = 4.0 * (50.0 / (p99 + 50.0))
    median_component = 2.0 * (25.0 / (p50 + 25.0))
    stability_component = 2.0 * (10.0 / (jitter + 10.0))
    penalty = (metrics.suspicious_pct * 0.35) + (metrics.empty_answer_pct * 0.2)
    return max(
        0.0,
        correctness_component
        + reliability_component
        + semantic_component
        + tail_component
        + worst_tail_component
        + median_component
        + stability_component
        - penalty,
    )


def summarize_resolver(profile: ResolverProfile, measurements: list[Measurement], stats: ResolverStats | None = None) -> ResolverResult:
    stats = stats or ResolverStats()
    overall = aggregate_metrics(measurements)
    cold = aggregate_metrics([m for m in measurements if m.pass_index == 1])
    warm = aggregate_metrics([m for m in measurements if m.pass_index > 1])
    score = compute_score(overall)
    reasons: list[str] = []
    caveats: list[str] = []
    if stats.circuit_failures:
        caveats.append(f"stopped after {stats.circuit_failures} consecutive failures")
    if stats.dnssec_validating is False:
        caveats.append("does not validate DNSSEC")
    if overall.correctness_pct >= 99.0:
        reasons.append("very high correctness")
    elif overall.correctness_pct >= 95.0:
        reasons.append("high correctness")
    if overall.transport_success_pct >= 99.0:
        reasons.append("excellent reachability")
    if overall.p95_ms is not None:
        reasons.append(f"p95 {overall.p95_ms:.0f}ms")
    if overall.nx_rewrite_pct > 0:
        caveats.append(f"rewrites NXDOMAIN on {overall.nx_rewrite_pct:.0f}% of tests")
    if overall.filtered_pct > 0:
        caveats.append(f"blocked {overall.filtered_pct:.0f}% of queries ({profile.policy} policy)")
    if overall.suspicious_pct > 0 and not overall.nx_rewrite_pct:
        caveats.append(f"{overall.suspicious_pct:.0f}% suspicious answers")
    if overall.timeout_pct > 0:
        caveats.append(f"{overall.timeout_pct:.0f}% timeouts")
    if profile.bootstrap_ms is not None:
        caveats.append(f"{profile.protocol} bootstrap {profile.bootstrap_ms:.0f}ms measured separately")
    return ResolverResult(profile, overall, cold, warm, score, reasons[:3], caveats[:3], stats)


def build_results(
    resolvers: list[ResolverProfile], measurements: list[Measurement], stats: dict[str, ResolverStats] | None = None
) -> list[ResolverResult]:
    by_resolver: dict[str, list[Measurement]] = {}
    resolver_by_id = {resolver.resolver_id: resolver for resolver in resolvers}
    for measurement in measurements:
        by_resolver.setdefault(measurement.resolver_id, []).append(measurement)
    results = [summarize_resolver(resolver_by_id[resolver_id], items, (stats or {}).get(resolver_id)) for resolver_id, items in by_resolver.items()]
    results.sort(key=lambda item: item.score, reverse=True)
    return results


def recommend_resolver(results: list[ResolverResult], target_os: str) -> Recommendation:
    if not results:
        return Recommendation(None, "low", [], ["no resolver results"], target_os)
    winner = results[0]
    runner_up = results[1] if len(results) > 1 else None
    confidence = "medium"
    if winner.overall.correctness_pct < 95.0:
        confidence = "low"
    elif runner_up is None:
        confidence = "medium"
    elif winner.score - runner_up.score >= 4 and winner.overall.correctness_pct >= 99.0:
        confidence = "high"
    reasons = [
        f"best score ({winner.score:.1f})",
        f"correctness {winner.overall.correctness_pct:.0f}%",
        f"reachability {winner.overall.transport_success_pct:.0f}%",
    ]
    if winner.overall.p95_ms is not None:
        reasons.append(f"p95 latency {winner.overall.p95_ms:.0f}ms")
    current = next((r for r in results if r.profile.is_current), None)
    if current is not None and (
        current is winner
        or (
            current.overall.correctness_pct >= 99.0
            and current.overall.p95_ms is not None
            and winner.overall.p95_ms is not None
            and current.overall.p95_ms - winner.overall.p95_ms <= 5.0
            and winner.score - current.score <= 3.0
        )
    ):
        reasons = [
            f"keep your current resolver {current.profile.endpoint}: it is "
            + ("the best score" if current is winner else f"within 3 points and 5 ms p95 of the best ({winner.profile.provider} {winner.profile.protocol})"),
            f"score {current.score:.1f}",
            f"correctness {current.overall.correctness_pct:.0f}%",
        ]
        if current.overall.p95_ms is not None:
            reasons.append(f"p95 latency {current.overall.p95_ms:.0f}ms")
        return Recommendation(current, confidence, reasons, current.caveats[:4], target_os, keep_current=True)
    caveats = winner.caveats[:]
    if winner.warm.n == 0:
        caveats.append("warm cache behavior was not measured")
    if winner.profile.family in {"auto", "dual"}:
        caveats.append("family-specific behavior may vary by network path")
    return Recommendation(winner, confidence, reasons[:4], caveats[:4], target_os)


def detect_target_os(override: str | None) -> str:
    if override:
        return override
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "linux"


def macos_service_name(device: str) -> str:
    """Map a device such as en0 to its networksetup service name; fall back to Wi-Fi."""
    block = run_command(["networksetup", "-listallhardwareports"])
    port = ""
    for line in block.splitlines():
        key, _, value = line.partition(":")
        if key.strip() == "Hardware Port":
            port = value.strip()
        elif key.strip() == "Device" and device and value.strip() == device and port:
            return port
    return "Wi-Fi"


def manual_switch_steps(profile: ResolverProfile, target_os: str, interface: str = "") -> list[str]:
    """Print-only guidance: the commands are shown to the user, never run."""
    if profile.protocol == "UDP":
        ip = profile.endpoint
        if target_os == "macos":
            service = macos_service_name(interface)
            return [
                f'Set DNS for the `{service}` service: `networksetup -setdnsservers "{service}" {ip}`',
                f'To undo, restore the DHCP servers: `networksetup -setdnsservers "{service}" Empty`',
                "Flush the cache: `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`",
            ]
        if target_os == "windows":
            alias = interface or "Wi-Fi"
            return [
                f'In an elevated PowerShell: `Set-DnsClientServerAddress -InterfaceAlias "{alias}" -ServerAddresses {ip}`',
                f'To undo: `Set-DnsClientServerAddress -InterfaceAlias "{alias}" -ResetServerAddresses`',
                "Flush the cache with `ipconfig /flushdns`.",
            ]
        iface = interface or "<interface>"
        nm_family = "ipv6" if ":" in ip else "ipv4"
        return [
            f"Set DNS now (systemd-resolved, lost on reconnect): `sudo resolvectl dns {iface} {ip}`",
            f'Persist with NetworkManager (list names with `nmcli connection show`): `sudo nmcli connection modify "<connection>" {nm_family}.dns {ip} {nm_family}.ignore-auto-dns yes`',
            "Flush the cache with `resolvectl flush-caches`.",
        ]
    if profile.protocol in {"DoT", "DoQ"}:
        host = urlparse(profile.endpoint).hostname
        return [
            f"Use the {profile.protocol} server `{host}` in a client that supports {profile.protocol}"
            + (" (for example Android Private DNS, or a local stub such as dnsproxy)." if profile.protocol == "DoT" else " (for example a local stub such as dnsproxy)."),
            "For system-wide encrypted DNS, use your OS or management profile tooling if it supports custom DoT/DoQ servers.",
            f"If your OS cannot use {profile.protocol} system-wide, prefer the top UDP recommendation for system DNS.",
        ]
    return [
        f"Use the DoH endpoint `{profile.endpoint}` in application or browser DNS settings"
        + (" (HTTP/3 is used automatically when the client supports it)." if profile.protocol == "DoH3" else "."),
        "For system-wide encrypted DNS, use your OS or management profile tooling if it supports custom DoH templates.",
        "If your OS cannot set custom DoH system-wide, prefer the top UDP recommendation for system DNS and use this DoH endpoint in browsers.",
    ]


def render_current_setup(state: SystemState) -> str:
    rows: list[list[str]] = []
    for resolver in state.resolvers:
        rows.append([
            resolver.interface or "—",
            resolver.nameserver,
            resolver.family,
            resolver.source or "—",
        ])
    if not rows:
        rows.append(["—", "none detected", "—", "—"])
    summary = make_table(["Interface", "Resolver", "Family", "Source"], rows)
    notes = ", ".join(state.notes) if state.notes else "none"
    search = ", ".join(state.search_domains[:5]) if state.search_domains else "none"
    return (
        f"Current Setup\n"
        f"OS: {state.os_name}\n"
        f"Active interface: {state.active_interface or 'unknown'}\n"
        f"Search domains: {search}\n"
        f"Notes: {notes}\n\n{summary}"
    )


def fmt_dnssec(value: bool | None) -> str:
    return "—" if value is None else ("yes" if value else "no")


def results_table(results: list[ResolverResult], verbose: bool = False) -> str:
    rows: list[list[str]] = []
    for index, result in enumerate(results, start=1):
        name = result.profile.provider + (" (current)" if result.profile.is_current else "")
        if result.profile.source in {"system", "custom"}:
            name += f" {result.profile.endpoint}"
        rows.append(
            [
                str(index),
                f"{result.score:.1f}",
                name,
                result.profile.protocol,
                result.profile.family,
                fmt_pct(result.overall.correctness_pct),
                fmt_pct(result.overall.transport_success_pct),
                fmt_ms(result.overall.p50_ms),
                fmt_ms(result.overall.p95_ms),
                fmt_ms(result.cold.p95_ms),
                fmt_ms(result.warm.p95_ms),
                fmt_pct(result.overall.nx_rewrite_pct),
            ]
            + (
                [
                    fmt_ms(result.overall.jitter_ms),
                    fmt_ms(result.stats.setup_ms),
                    fmt_dnssec(result.stats.dnssec_validating),
                    fmt_pct(result.overall.timeout_pct),
                    fmt_pct(result.overall.filtered_pct),
                    result.profile.policy,
                ]
                if verbose
                else []
            )
            + ["; ".join(result.caveats[:1]) or "—"]
        )
    headers = ["Rank", "Score", "Resolver", "Proto", "Family", "Correct", "Reach", "p50", "p95", "Cold", "Warm", "NXrw"]
    if verbose:
        headers += ["Jitter", "Setup", "DNSSEC", "T/O", "Filt", "Policy"]
    return make_table(headers + ["Caveat"], rows)


def bench_rows(results: list[ResolverResult]) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    for result in results:
        output.append(
            {
                "resolver": asdict(result.profile),
                "score": result.score,
                "overall": asdict(result.overall),
                "cold": asdict(result.cold),
                "warm": asdict(result.warm),
                "reasons": result.reasons,
                "caveats": result.caveats,
                "bootstrap_ms": result.profile.bootstrap_ms,
                "setup_ms": result.stats.setup_ms,
                "reconnects": result.stats.reconnects,
                "circuit_open": bool(result.stats.circuit_failures),
                "policy": result.profile.policy,
                "filtered_pct": result.overall.filtered_pct,
                "dnssec_validating": result.stats.dnssec_validating,
            }
        )
    return output


def raw_measurement_rows(measurements: list[Measurement]) -> list[dict[str, Any]]:
    return [asdict(measurement) for measurement in measurements]


def _number_arg(kind: type, valid: Any, expected: str) -> Any:
    def convert(value: str) -> Any:
        try:
            number = kind(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid value {value!r}: expected {expected}") from None
        if not valid(number):
            raise argparse.ArgumentTypeError(f"invalid value {value!r}: expected {expected}")
        return number

    return convert


positive_int = _number_arg(int, lambda n: n > 0, "a positive integer")
positive_float = _number_arg(float, lambda n: n > 0, "a positive number")
non_negative_int = _number_arg(int, lambda n: n >= 0, "a non-negative integer")
edns_payload_arg = _number_arg(int, lambda n: 512 <= n <= 65535, "an integer from 512 to 65535")


def ip_arg(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid IP address: {value!r}") from None
    return value


def https_url_arg(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise argparse.ArgumentTypeError(f"invalid DoH URL {value!r}: expected https://host/path")
    return value


def _host_port_arg(scheme: str, label: str) -> Any:
    def convert(value: str) -> str:
        raw = value if "://" in value else f"{scheme}://{value}"
        parsed = urlparse(raw)
        try:
            port = parsed.port
        except ValueError:
            port = -1
        if parsed.scheme != scheme or not parsed.hostname or port == -1 or parsed.path not in ("", "/") or parsed.query or "@" in parsed.netloc:
            raise argparse.ArgumentTypeError(f"invalid {label} server {value!r}: expected HOST[:PORT] or {scheme}://HOST[:PORT]")
        return f"{scheme}://{parsed.netloc}"

    return convert


dot_arg = _host_port_arg("tls", "DoT")
doq_arg = _host_port_arg("quic", "DoQ")


def providers_arg(value: str) -> list[str]:
    chosen = [part.strip().lower() for part in value.split(",") if part.strip()]
    unknown = [part for part in chosen if part not in PROVIDER_NAMES]
    if not chosen or unknown:
        raise argparse.ArgumentTypeError(f"invalid providers {value!r}: expected a comma list of {','.join(PROVIDER_NAMES)}")
    return chosen


def protocols_arg(value: str) -> list[str]:
    by_lower = {name.lower(): name for name in PROTOCOLS}
    chosen = [part.strip().lower() for part in value.split(",") if part.strip()]
    unknown = [part for part in chosen if part not in by_lower]
    if not chosen or unknown:
        raise argparse.ArgumentTypeError(f"invalid protocols {value!r}: expected a comma list of {','.join(by_lower)}")
    return [by_lower[part] for part in chosen]


def qtypes_arg(value: str) -> str:
    try:
        parse_qtypes(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None
    return value


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    commands = {"bench", "recommend", "inspect", "compare"}
    argv_list = list(argv if argv is not None else sys.argv[1:])
    if not argv_list or argv_list[0] not in commands:
        if argv_list and argv_list[0] in {"-h", "--help", "--version"}:
            pass
        else:
            argv_list.insert(0, "recommend")

    parser = argparse.ArgumentParser(description="Evaluate which DNS resolver is best for this client and workload.")
    parser.add_argument("--version", action="version", version=f"dnsgauge {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=False)

    def add_common_flags(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument("--timeout", type=positive_float, default=DEFAULT_TIMEOUT, help="Per-query timeout in seconds.")
        subparser.add_argument("--passes", type=positive_int, default=DEFAULT_PASSES, help="Number of passes to run. Pass 1 is cold, later passes are warm.")
        subparser.add_argument("--qtypes", type=qtypes_arg, default=DEFAULT_QTYPES, help="Comma-separated QTYPEs to test.")
        subparser.add_argument("--edns-payload", type=edns_payload_arg, default=DEFAULT_EDNS_PAYLOAD, help="EDNS0 UDP payload size.")
        subparser.add_argument("--udp", type=ip_arg, action="append", default=[], help="Add a custom UDP resolver IP. Repeatable.")
        subparser.add_argument("--doh", type=https_url_arg, action="append", default=[], help="Add a custom DoH resolver URL. Repeatable.")
        subparser.add_argument("--dot", type=dot_arg, action="append", default=[], help="Add a custom DoT server, HOST[:PORT] or tls://HOST[:PORT]. Repeatable.")
        subparser.add_argument("--doh3", type=https_url_arg, action="append", default=[], help="Add a custom DoH3 URL (https://...). Repeatable; needs aioquic.")
        subparser.add_argument("--doq", type=doq_arg, action="append", default=[], help="Add a custom DoQ server, HOST[:PORT] or quic://HOST[:PORT]. Repeatable; needs aioquic.")
        subparser.add_argument("--providers", type=providers_arg, default=None, help=f"Only test these providers, comma-separated and case-insensitive: {','.join(PROVIDER_NAMES)}.")
        subparser.add_argument("--protocols", type=protocols_arg, default=list(PROTOCOLS), help="Comma-separated transports to test: udp,doh,dot,doh3,doq. DoH3 and DoQ need aioquic.")
        subparser.add_argument("--domains", type=positive_int, default=DEFAULT_DOMAINS_COUNT, help="Approximate number of positive domains to include.")
        subparser.add_argument("--seed", type=int, default=None, help="Random seed.")
        subparser.add_argument("--workload", choices=["auto", "browser", "system", "public", "file"], default="public", help="Workload source (default public). auto and browser read local browser history and send those hostnames to every tested resolver.")
        subparser.add_argument("--domains-file", type=str, default=None, help="Read exact workload domains from a file.")
        subparser.add_argument("--family", choices=["auto", "ipv4", "ipv6", "both"], default="auto", help="Filter families when possible.")
        subparser.add_argument("--bootstrap-mode", choices=["measure", "separate", "skip"], default="separate", help="Hostname bootstrap timing for DoH, DoT, DoH3 and DoQ: skip it, or report it separately (measure is the same as separate).")
        subparser.add_argument("--correctness-baseline", action="append", default=[], help="Resolver id or provider name to use as correctness baseline. Repeatable.")
        subparser.add_argument("--pace-ms", type=non_negative_int, default=DEFAULT_PACE_MS, help="Delay between queries to the same resolver, to avoid overloading it.")
        subparser.add_argument("--workers", type=positive_int, default=DEFAULT_WORKERS, help="Resolvers benchmarked in parallel; 1 is sequential.")
        subparser.add_argument("--max-consecutive-failures", type=non_negative_int, default=DEFAULT_MAX_CONSECUTIVE_FAILURES, help="Stop querying a resolver after this many transport failures in a row; 0 disables.")
        subparser.add_argument("--no-dnssec-check", dest="dnssec_check", action="store_false", help="Skip the per-resolver DNSSEC validation probe (one query for dnssec-failed.org).")
        subparser.add_argument("--format", choices=["table", "json"], default="table", help="Output format.")
        subparser.add_argument("--verbose", action="store_true", help="Table: also show jitter, setup ms, DNSSEC, timeouts, filtered and policy.")
        subparser.add_argument("--output", metavar="PATH", default=None, help="Write the report to PATH instead of stdout.")
        subparser.add_argument("--quiet", action="store_true", help="Suppress the progress line and informational notes; errors still print.")
        subparser.add_argument("--include-current", dest="include_current", action="store_true", default=True, help="Include current system resolver(s).")
        subparser.add_argument("--no-current", dest="include_current", action="store_false", help="Do not include current system resolver(s).")

    bench = subparsers.add_parser("bench", help="Run raw benchmarking.")
    add_common_flags(bench)

    recommend = subparsers.add_parser("recommend", help="Recommend the best resolver for this machine.")
    add_common_flags(recommend)
    recommend.add_argument("--for", dest="target_os", choices=["macos", "linux", "windows"], default=None, help="Render switch guidance for a target OS.")

    inspect = subparsers.add_parser("inspect", help="Inspect the current network and DNS setup.")
    inspect.add_argument("--format", choices=["table", "json"], default="table", help="Output format.")

    compare = subparsers.add_parser("compare", help="Compare two JSON reports from bench or recommend.")
    compare.add_argument("report_a", metavar="A.json")
    compare.add_argument("report_b", metavar="B.json")
    compare.add_argument("--format", choices=["table", "json"], default="table", help="Output format.")

    args = parser.parse_args(argv_list)
    if getattr(args, "workload", None) == "file" and not args.domains_file:
        parser.error("--workload file requires --domains-file")
    return args


def emit_report(text: str, args: argparse.Namespace) -> int:
    if not args.output:
        print(text)
        return 0
    Path(args.output).write_text(text + "\n", encoding="utf-8")
    if not args.quiet:
        print(f"wrote {args.output}", file=sys.stderr)
    return 0


def run_bench_or_recommend(args: argparse.Namespace) -> int:
    system_state = discover_system_state()
    qtypes = parse_qtypes(args.qtypes)
    workload, workload_meta = build_workload(args.workload, args.domains_file, qtypes, args.domains, args.seed)
    if workload_meta["selected_source"] == "browser" and not args.quiet:
        print(
            f"Note: using {workload_meta['positive_domains']} hostnames from local browser history; "
            "each is sent to every tested resolver. Use --workload public to avoid this.",
            file=sys.stderr,
        )
    protocols = args.protocols
    if not dns.quic.have_quic and any(name in protocols for name in QUIC_PROTOCOLS):
        if not args.quiet:
            print("Note: skipping DoH3 and DoQ; install aioquic to test them: pip install 'dnsgauge[quic]'.", file=sys.stderr)
        protocols = [name for name in protocols if name not in QUIC_PROTOCOLS]
    resolvers = build_resolvers(system_state, args.include_current, args.udp, args.doh, args.family, protocols, custom_dot=args.dot, custom_doh3=args.doh3, custom_doq=args.doq)
    resolvers = filter_providers(resolvers, args.providers)
    resolvers = apply_bootstrap_measurements(resolvers, args.bootstrap_mode, args.family)
    if not resolvers:
        print("No resolvers available for the requested configuration.", file=sys.stderr)
        return 1

    stats: dict[str, ResolverStats] = {}
    measurements = run_measurements(
        resolvers=resolvers,
        workload=workload,
        passes=max(1, args.passes),
        timeout=args.timeout,
        edns_payload=args.edns_payload,
        pace_ms=max(0, args.pace_ms),
        seed=args.seed,
        show_progress=args.format == "table" and sys.stderr.isatty() and not args.quiet,
        family_mode=args.family,
        workers=args.workers,
        max_consecutive_failures=args.max_consecutive_failures,
        stats=stats,
        dnssec_check=args.dnssec_check,
    )
    baseline_ids = choose_baseline_ids(args.correctness_baseline, resolvers)
    apply_correctness_validation(measurements, baseline_ids)
    results = build_results(resolvers, measurements, stats)

    if args.format == "json":
        target_os = detect_target_os(getattr(args, "target_os", None))
        recommendation = recommend_resolver(results, target_os) if args.command == "recommend" else None
        payload = {
            "schema_version": 1,
            "command": args.command,
            "version": VERSION,
            "system_state": asdict(system_state),
            "workload": workload_meta,
            "baselines": baseline_ids,
            "results": bench_rows(results),
            "measurements": raw_measurement_rows(measurements),
        }
        if recommendation:
            payload["recommendation"] = {
                "winner": recommendation.winner.profile.resolver_id if recommendation.winner else None,
                "confidence": recommendation.confidence,
                "reasons": recommendation.reasons,
                "caveats": recommendation.caveats,
                "keep_current": recommendation.keep_current,
                "switch_steps": manual_switch_steps(recommendation.winner.profile, recommendation.switch_target_os, system_state.active_interface)
                if recommendation.winner and not recommendation.keep_current
                else [],
            }
        return emit_report(json.dumps(payload, indent=2), args)

    lines: list[str] = []
    out = lines.append
    out(render_current_setup(system_state))
    out("")
    out(
        f"Workload source: {workload_meta['selected_source']} | positives={workload_meta['positive_domains']} "
        f"| nxdomain={workload_meta['nxdomain_cases']} | qtypes={','.join(label for label, _ in qtypes)}"
    )
    out(f"Correctness baselines: {', '.join(baseline_ids) if baseline_ids else 'none'}")
    out("")
    out(results_table(results, args.verbose))

    if args.command == "recommend":
        target_os = detect_target_os(getattr(args, "target_os", None))
        recommendation = recommend_resolver(results, target_os)
        if recommendation.winner:
            out("")
            out("Recommendation")
            label = "Keep current" if recommendation.keep_current else "Winner"
            out(f"{label}: {recommendation.winner.profile.provider} {recommendation.winner.profile.protocol} ({recommendation.winner.profile.endpoint})")
            out(f"Confidence: {recommendation.confidence}")
            out(f"Why: {', '.join(recommendation.reasons)}")
            if recommendation.caveats:
                out(f"Caveats: {', '.join(recommendation.caveats)}")
            if not recommendation.keep_current:
                out("")
                out(f"Switch Guidance ({recommendation.switch_target_os})")
                for index, step in enumerate(manual_switch_steps(recommendation.winner.profile, recommendation.switch_target_os, system_state.active_interface), start=1):
                    out(f"{index}. {step}")
    return emit_report("\n".join(lines), args)


def run_inspect(args: argparse.Namespace) -> int:
    state = discover_system_state()
    if args.format == "json":
        print(json.dumps({"schema_version": 1, "system_state": asdict(state)}, indent=2))
    else:
        print(render_current_setup(state))
    return 0


class CompareError(Exception):
    pass


def load_report(path: str) -> dict[str, dict[str, Any]]:
    """Read a bench/recommend JSON report and return its results keyed by resolver_id."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        raise CompareError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CompareError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("results"), list):
        raise CompareError(f"{path} is not a dnsgauge schema_version 1 bench/recommend report")
    try:
        return {row["resolver"]["resolver_id"]: row for row in data["results"]}
    except (KeyError, TypeError) as exc:
        raise CompareError(f"{path} has a malformed results entry") from exc


def compare_rows(a: dict[str, dict[str, Any]], b: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    def metric(row: dict[str, Any] | None, *keys: str) -> Any:
        for key in keys:
            row = row.get(key) if isinstance(row, dict) else None
        return row

    def delta(x: Any, y: Any) -> float | None:
        return y - x if isinstance(x, (int, float)) and isinstance(y, (int, float)) else None

    rows = []
    for rid in [*a, *(k for k in b if k not in a)]:
        ra, rb = a.get(rid), b.get(rid)
        score_a, score_b = metric(ra, "score"), metric(rb, "score")
        p95_a, p95_b = metric(ra, "overall", "p95_ms"), metric(rb, "overall", "p95_ms")
        rows.append(
            {
                "resolver_id": rid,
                "missing": "B" if rb is None else "A" if ra is None else None,
                "score_a": score_a,
                "score_b": score_b,
                "score_delta": delta(score_a, score_b),
                "p95_a": p95_a,
                "p95_b": p95_b,
                "p95_delta": delta(p95_a, p95_b),
                "correctness_a": metric(ra, "overall", "correctness_pct"),
                "correctness_b": metric(rb, "overall", "correctness_pct"),
            }
        )
    return rows


def run_compare(args: argparse.Namespace) -> int:
    try:
        rows = compare_rows(load_report(args.report_a), load_report(args.report_b))
    except CompareError as exc:
        print(f"dnsgauge: error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps({"schema_version": 1, "command": "compare", "version": VERSION, "results": rows}, indent=2))
        return 0

    def num(value: float | None, signed: bool = False) -> str:
        return "—" if value is None else f"{value:+.1f}" if signed else f"{value:.1f}"

    table = [
        [
            row["resolver_id"] + (f" (missing in {row['missing']})" if row["missing"] else ""),
            num(row["score_a"]), num(row["score_b"]), num(row["score_delta"], True),
            fmt_ms(row["p95_a"]), fmt_ms(row["p95_b"]), "—" if row["p95_delta"] is None else f"{row['p95_delta']:+.0f}",
            f"{fmt_pct(row['correctness_a'])}/{fmt_pct(row['correctness_b'])}",
        ]
        for row in rows
    ]
    print(make_table(["Resolver", "Score A", "Score B", "Delta", "p95 A", "p95 B", "Delta", "Correct A/B"], table))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "inspect":
            return run_inspect(args)
        if args.command == "compare":
            return run_compare(args)
        return run_bench_or_recommend(args)
    except KeyboardInterrupt:
        sys.stderr.write("\nInterrupted.\n")
        return 130
    except (OSError, UnicodeDecodeError) as exc:  # e.g. unreadable --domains-file
        print(f"dnsgauge: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
