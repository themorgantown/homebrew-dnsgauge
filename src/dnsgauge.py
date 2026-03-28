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
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

import httpx
import dns.exception
import dns.flags
import dns.message
import dns.query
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
    protocol: str  # UDP or DoH
    endpoint: str
    family: str = "auto"
    is_current: bool = False
    source: str = "default"
    bootstrap_ms: Optional[float] = None
    bootstrap_families: Tuple[str, ...] = ()


DEFAULT_RESOLVERS: List[ResolverProfile] = [
    ResolverProfile("cloudflare-udp-v4", "Cloudflare", "UDP", "1.1.1.1", "ipv4"),
    ResolverProfile("cloudflare-doh", "Cloudflare", "DoH", "https://cloudflare-dns.com/dns-query"),
    ResolverProfile("google-udp-v4", "Google", "UDP", "8.8.8.8", "ipv4"),
    ResolverProfile("google-doh", "Google", "DoH", "https://dns.google/dns-query"),
    ResolverProfile("quad9-udp-v4", "Quad9", "UDP", "9.9.9.9", "ipv4"),
    ResolverProfile("quad9-doh", "Quad9", "DoH", "https://dns.quad9.net/dns-query"),
    ResolverProfile("adguard-udp-v4", "AdGuard", "UDP", "94.140.14.14", "ipv4"),
    ResolverProfile("adguard-doh", "AdGuard", "DoH", "https://dns.adguard-dns.com/dns-query"),
    ResolverProfile("opendns-udp-v4", "OpenDNS", "UDP", "208.67.222.222", "ipv4"),
]

DEFAULT_BASELINE_IDS = ("current", "cloudflare-udp-v4", "google-udp-v4")


@dataclass
class WorkloadEntry:
    domain: str
    qtypes: List[Tuple[str, int]]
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
    resolvers: List[SystemResolver] = field(default_factory=list)
    search_domains: List[str] = field(default_factory=list)
    local_stub: bool = False
    split_dns: bool = False
    vpn_detected: bool = False
    notes: List[str] = field(default_factory=list)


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
    latency_ms: Optional[float]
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
    bootstrap_ms: Optional[float] = None


@dataclass
class AggregateMetrics:
    n: int
    transport_success_pct: float
    semantic_success_pct: float
    correctness_pct: float
    suspicious_pct: float
    timeout_pct: float
    p50_ms: Optional[float]
    p95_ms: Optional[float]
    p99_ms: Optional[float]
    jitter_ms: Optional[float]
    nx_rewrite_pct: float
    empty_answer_pct: float
    servfail_pct: float
    trunc_pct: float
    tcpfb_pct: float
    http_err_pct: float
    parse_err_pct: float


@dataclass
class ResolverResult:
    profile: ResolverProfile
    overall: AggregateMetrics
    cold: AggregateMetrics
    warm: AggregateMetrics
    score: float
    reasons: List[str]
    caveats: List[str]


@dataclass
class Recommendation:
    winner: Optional[ResolverResult]
    confidence: str
    reasons: List[str]
    caveats: List[str]
    switch_target_os: str


def percentile(sorted_vals: List[float], p: float) -> Optional[float]:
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


def fmt_ms(value: Optional[float]) -> str:
    return "—" if value is None else f"{value:.0f}"


def fmt_pct(value: Optional[float]) -> str:
    return "—" if value is None else f"{value:.0f}%"


def make_table(headers: List[str], rows: List[List[str]]) -> str:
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


def parse_scutil_dns(output: str) -> SystemState:
    state = SystemState(os_name="macos")
    if not output:
        return state
    resolver_blocks = re.split(r"\n(?=resolver #\d+)", output)
    for block in resolver_blocks:
        nameservers = re.findall(r"nameserver\[[0-9]+\]\s*:\s*(\S+)", block)
        interface_match = re.search(r"if_index\s*:\s*\d+\s+\(([^)]+)\)", block)
        search_match = re.findall(r"search domain\[[0-9]+\]\s*:\s*(\S+)", block)
        if "flags    : Request" not in block and "reach    : Reachable" not in block:
            continue
        interface = interface_match.group(1) if interface_match else ""
        if interface and not state.active_interface:
            state.active_interface = interface
        for search in search_match:
            if search not in state.search_domains:
                state.search_domains.append(search)
        for nameserver in nameservers:
            family = "ipv6" if ":" in nameserver else "ipv4"
            state.resolvers.append(SystemResolver(nameserver, family, interface, "scutil"))
            if nameserver.startswith("127.") or nameserver == "::1":
                state.local_stub = True
    return state


def parse_resolvectl_status(output: str) -> SystemState:
    state = SystemState(os_name="linux")
    if not output:
        return state
    current_interface = ""
    for line in output.splitlines():
        line = line.rstrip()
        link_match = re.match(r"Link\s+\d+\s+\(([^)]+)\)", line.strip())
        if link_match:
            current_interface = link_match.group(1)
            if not state.active_interface:
                state.active_interface = current_interface
            continue
        if "Current DNS Server:" in line:
            nameserver = line.split(":", 1)[1].strip()
            family = "ipv6" if ":" in nameserver else "ipv4"
            state.resolvers.append(SystemResolver(nameserver, family, current_interface, "resolvectl"))
            if nameserver.startswith("127.") or nameserver == "::1":
                state.local_stub = True
        elif "DNS Servers:" in line:
            servers = re.findall(r"([0-9a-fA-F:.]+)", line.split(":", 1)[1])
            for nameserver in servers:
                family = "ipv6" if ":" in nameserver else "ipv4"
                if not any(r.nameserver == nameserver and r.interface == current_interface for r in state.resolvers):
                    state.resolvers.append(SystemResolver(nameserver, family, current_interface, "resolvectl"))
        elif "DNS Domain:" in line or "DNS Domains:" in line:
            for domain in line.split(":", 1)[1].split():
                if domain != "~." and domain not in state.search_domains:
                    state.search_domains.append(domain)
                if domain.startswith("~"):
                    state.split_dns = True
    return state


def parse_resolv_conf(contents: str) -> List[SystemResolver]:
    resolvers: List[SystemResolver] = []
    for line in contents.splitlines():
        line = line.strip()
        if not line.startswith("nameserver "):
            continue
        nameserver = line.split(None, 1)[1].strip()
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

    notes: List[str] = []
    if state.local_stub:
        notes.append("local stub/cache detected")
    if state.split_dns:
        notes.append("split DNS detected")
    state.notes = notes
    return state


def qtype_from_label(label: str) -> Optional[int]:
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


def parse_qtypes(csv_value: str) -> List[Tuple[str, int]]:
    parsed: List[Tuple[str, int]] = []
    for token in [part.strip().upper() for part in csv_value.split(",") if part.strip()]:
        qtype_value = qtype_from_label(token)
        if qtype_value is not None:
            parsed.append((token, qtype_value))
    return parsed or [("A", int(dns.rdatatype.A))]


def normalize_domain(domain: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    return domain


def extract_hostnames_from_text(text: str, limit: int = 100) -> List[str]:
    hosts: List[str] = []
    seen = set()
    for match in re.finditer(r"https?://([^/\s:]+)", text):
        host = normalize_domain(match.group(1))
        if "." not in host or host in seen:
            continue
        seen.add(host)
        hosts.append(host)
        if len(hosts) >= limit:
            break
    return hosts


def browser_history_candidates() -> List[Tuple[str, str, str]]:
    home = Path.home()
    system = platform.system().lower()
    candidates: List[Tuple[str, str, str]] = []
    if system == "darwin":
        candidates.extend(
            [
                ("chrome", str(home / "Library/Application Support/Google/Chrome/Default/History"), "chrome"),
                ("edge", str(home / "Library/Application Support/Microsoft Edge/Default/History"), "chrome"),
                ("brave", str(home / "Library/Application Support/BraveSoftware/Brave-Browser/Default/History"), "chrome"),
                ("safari", str(home / "Library/Safari/History.db"), "safari"),
            ]
        )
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


def read_sqlite_hosts(path: str, browser_kind: str, limit: int = 100) -> List[str]:
    source = Path(path)
    if not source.exists():
        return []
    hosts: List[str] = []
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
            host = normalize_domain(urlparse(url).hostname or "")
            if not host or "." not in host or host in seen:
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


def load_browser_domains(limit: int = 30) -> List[str]:
    hosts: List[str] = []
    seen = set()
    for _, path, browser_kind in browser_history_candidates():
        for host in read_sqlite_hosts(path, browser_kind, limit=limit):
            if host not in seen:
                seen.add(host)
                hosts.append(host)
                if len(hosts) >= limit:
                    return hosts
    return hosts


def load_system_cache_domains(limit: int = 30) -> List[str]:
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
            host = normalize_domain(line)
            if "." not in host or host in seen:
                continue
            seen.add(host)
            hosts.append(host)
            if len(hosts) >= limit:
                break
        return hosts
    text = run_command(["journalctl", "--no-pager", "-u", "systemd-resolved", "-n", "200"], timeout=5.0)
    return extract_hostnames_from_text(text.replace(" cache ", " http://"), limit=limit)


def load_domains_file(path: str, limit: int) -> List[str]:
    domains: List[str] = []
    seen = set()
    for line in Path(path).read_text().splitlines():
        domain = normalize_domain(line)
        if "." not in domain or domain in seen:
            continue
        seen.add(domain)
        domains.append(domain)
        if len(domains) >= limit:
            break
    return domains


def build_workload(
    workload_mode: str,
    domains_file: Optional[str],
    qtypes: List[Tuple[str, int]],
    limit: int,
    seed: Optional[int],
) -> Tuple[List[WorkloadEntry], Dict[str, Any]]:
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

    domains = [normalize_domain(d) for d in domains if "." in normalize_domain(d)]
    domains = list(dict.fromkeys(domains))
    rng.shuffle(domains)
    positive_domains = domains[: max(3, min(limit, len(domains)))]

    entries: List[WorkloadEntry] = [
        WorkloadEntry(domain=domain, qtypes=qtypes, expectation="positive", source=source)
        for domain in positive_domains
    ]

    nxdomain_qtypes = [(label, value) for label, value in qtypes if label in {"A", "AAAA", "HTTPS", "SVCB"}]
    if not nxdomain_qtypes:
        nxdomain_qtypes = [qtypes[0]]
    nxdomain_count = min(3, max(1, len(positive_domains) // 4))
    for idx in range(nxdomain_count):
        token = hashlib.sha1(f"{seed}-{idx}-{source}".encode("utf-8")).hexdigest()[:10]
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


def build_resolvers(
    system_state: SystemState,
    include_current: bool,
    custom_udp: List[str],
    custom_doh: List[str],
    family_mode: str,
) -> List[ResolverProfile]:
    resolvers: List[ResolverProfile] = []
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
            if include_family(profile.family) and profile.endpoint not in seen:
                seen.add(profile.endpoint)
                resolvers.append(profile)

    for profile in DEFAULT_RESOLVERS:
        if include_family(profile.family) and profile.endpoint not in seen:
            seen.add(profile.endpoint)
            resolvers.append(profile)

    for idx, endpoint in enumerate(custom_udp):
        family = family_from_endpoint(endpoint)
        if include_family(family) and endpoint not in seen:
            seen.add(endpoint)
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

    for idx, endpoint in enumerate(custom_doh):
        if endpoint not in seen:
            seen.add(endpoint)
            resolvers.append(
                ResolverProfile(
                    resolver_id=f"custom-doh-{idx + 1}",
                    provider="Custom",
                    protocol="DoH",
                    endpoint=endpoint,
                    family="auto",
                    source="custom",
                )
            )
    return resolvers


def measure_doh_bootstrap(profile: ResolverProfile, family_mode: str) -> Tuple[Optional[float], Tuple[str, ...]]:
    if profile.protocol != "DoH":
        return None, ()
    host = urlparse(profile.endpoint).hostname
    if not host:
        return None, ()
    resolver = dns.resolver.Resolver()
    start = time.perf_counter()
    families: List[str] = []
    try:
        if family_mode in {"auto", "both", "ipv4"}:
            answers = resolver.resolve(host, "A")
            if answers:
                families.append("ipv4")
        if family_mode in {"auto", "both", "ipv6"}:
            answers = resolver.resolve(host, "AAAA")
            if answers:
                families.append("ipv6")
    except Exception:
        pass
    elapsed = (time.perf_counter() - start) * 1000.0
    return elapsed, tuple(sorted(set(families)))


def apply_bootstrap_measurements(
    resolvers: List[ResolverProfile],
    bootstrap_mode: str,
    family_mode: str,
) -> List[ResolverProfile]:
    updated: List[ResolverProfile] = []
    for profile in resolvers:
        bootstrap_ms, families = (None, ())
        if profile.protocol == "DoH" and bootstrap_mode != "skip":
            bootstrap_ms, families = measure_doh_bootstrap(profile, family_mode)
        family = profile.family
        if families and profile.family == "auto":
            if len(families) == 1:
                family = families[0]
            else:
                family = "dual"
        updated.append(
            ResolverProfile(
                resolver_id=profile.resolver_id,
                provider=profile.provider,
                protocol=profile.protocol,
                endpoint=profile.endpoint,
                family=family,
                is_current=profile.is_current,
                source=profile.source,
                bootstrap_ms=bootstrap_ms if bootstrap_mode in {"measure", "separate"} else None,
                bootstrap_families=families,
            )
        )
    if family_mode in {"ipv4", "ipv6"}:
        filtered: List[ResolverProfile] = []
        for profile in updated:
            if profile.protocol == "UDP" and profile.family != family_mode:
                continue
            if profile.protocol == "DoH" and profile.bootstrap_families and family_mode not in profile.bootstrap_families:
                continue
            filtered.append(profile)
        return filtered
    return updated


def make_dns_query(domain: str, qtype_int: int, edns_payload: int) -> dns.message.Message:
    message = dns.message.make_query(domain, qtype_int)
    message.use_edns(edns=0, payload=edns_payload)
    return message


def fingerprint_response(message: dns.message.Message) -> Tuple[str, int]:
    records: List[str] = []
    count = 0
    for rrset in message.answer:
        for item in rrset:
            count += 1
            records.append(f"{dns.rdatatype.to_text(rrset.rdtype)}:{item.to_text()}")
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
    start = time.perf_counter()
    try:
        response = dns.query.udp(query, profile.endpoint, timeout=timeout)
        end = time.perf_counter()
        trunc = bool(response.flags & dns.flags.TC)
        if trunc:
            tcp_start = time.perf_counter()
            try:
                response = dns.query.tcp(query, profile.endpoint, timeout=timeout)
                end = time.perf_counter()
                tcp_end = time.perf_counter()
                fingerprint, answer_count = fingerprint_response(response)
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
                    latency_ms=(tcp_end - tcp_start) * 1000.0,
                    transport_ok=True,
                    semantic_kind=semantic_kind_from_response(response),
                    resp_bytes=len(response.to_wire()),
                    answer_count=answer_count,
                    answer_fingerprint=fingerprint,
                    trunc=True,
                    tcp_fallback=True,
                    bootstrap_ms=profile.bootstrap_ms,
                )
            except Exception:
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
                    latency_ms=(end - start) * 1000.0,
                    transport_ok=False,
                    semantic_kind="other",
                    resp_bytes=len(response.to_wire()),
                    trunc=True,
                    tcp_fallback=True,
                    bootstrap_ms=profile.bootstrap_ms,
                )
        fingerprint, answer_count = fingerprint_response(response)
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
            latency_ms=(end - start) * 1000.0,
            transport_ok=True,
            semantic_kind=semantic_kind_from_response(response),
            resp_bytes=len(response.to_wire()),
            answer_count=answer_count,
            answer_fingerprint=fingerprint,
            bootstrap_ms=profile.bootstrap_ms,
        )
    except dns.exception.Timeout:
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
            latency_ms=None,
            transport_ok=False,
            semantic_kind="timeout",
            resp_bytes=0,
            bootstrap_ms=profile.bootstrap_ms,
        )
    except Exception:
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
            latency_ms=None,
            transport_ok=False,
            semantic_kind="other",
            resp_bytes=0,
            bootstrap_ms=profile.bootstrap_ms,
        )


def doh_query(
    profile: ResolverProfile,
    entry: WorkloadEntry,
    qtype_label: str,
    qtype_int: int,
    timeout: float,
    edns_payload: int,
    client: Optional[httpx.Client],
    pass_index: int,
) -> Measurement:
    query = make_dns_query(entry.domain, qtype_int, edns_payload)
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
                latency_ms=(end - start) * 1000.0,
                transport_ok=False,
                semantic_kind="http_err",
                resp_bytes=len(response.content or b""),
                http_version=http_version,
                bootstrap_ms=profile.bootstrap_ms,
            )
        dns_response = dns.message.from_wire(response.content)
        fingerprint, answer_count = fingerprint_response(dns_response)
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
            latency_ms=(end - start) * 1000.0,
            transport_ok=True,
            semantic_kind=semantic_kind_from_response(dns_response),
            resp_bytes=len(response.content or b""),
            answer_count=answer_count,
            answer_fingerprint=fingerprint,
            http_version=http_version,
            bootstrap_ms=profile.bootstrap_ms,
        )
    except httpx.TimeoutException:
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
            latency_ms=None,
            transport_ok=False,
            semantic_kind="timeout",
            resp_bytes=0,
            bootstrap_ms=profile.bootstrap_ms,
        )
    except dns.exception.DNSException:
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
            latency_ms=None,
            transport_ok=False,
            semantic_kind="parse_err",
            resp_bytes=0,
            bootstrap_ms=profile.bootstrap_ms,
        )
    except Exception:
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
            latency_ms=None,
            transport_ok=False,
            semantic_kind="other",
            resp_bytes=0,
            bootstrap_ms=profile.bootstrap_ms,
        )


def progress_line(done: int, total: int, avg_ms: float, eta_s: float) -> str:
    pct = int(done / total * 100) if total else 0
    return f"Progress {done}/{total} ({pct}%) | avg {avg_ms:.0f}ms | ETA {int(eta_s):02d}s"


def print_status(line: str) -> None:
    sys.stdout.write("\r" + line + " " * 8)
    sys.stdout.flush()


def run_measurements(
    resolvers: List[ResolverProfile],
    workload: List[WorkloadEntry],
    passes: int,
    timeout: float,
    edns_payload: int,
    pace_ms: int,
    seed: Optional[int],
    bootstrap_mode: str,
    show_progress: bool,
) -> List[Measurement]:
    rng = random.Random(seed)
    all_tasks: List[Tuple[int, ResolverProfile, WorkloadEntry, Tuple[str, int]]] = []
    for pass_index in range(1, max(1, passes) + 1):
        pass_tasks: List[Tuple[int, ResolverProfile, WorkloadEntry, Tuple[str, int]]] = []
        for entry in workload:
            for qtype in entry.qtypes:
                shuffled_resolvers = resolvers[:]
                rng.shuffle(shuffled_resolvers)
                for resolver in shuffled_resolvers:
                    pass_tasks.append((pass_index, resolver, entry, qtype))
        rng.shuffle(pass_tasks)
        all_tasks.extend(pass_tasks)

    total = len(all_tasks)
    done = 0
    ema_ms: Optional[float] = None
    measurements: List[Measurement] = []
    bootstrap_included: set[str] = set()
    doh_client = httpx.Client(http2=True, verify=True)
    try:
        for pass_index, resolver, entry, qtype in all_tasks:
            label, value = qtype
            if resolver.protocol == "UDP":
                measurement = udp_query(resolver, entry, label, value, timeout, edns_payload, pass_index)
            else:
                measurement = doh_query(resolver, entry, label, value, timeout, edns_payload, doh_client, pass_index)
                if (
                    bootstrap_mode == "measure"
                    and resolver.bootstrap_ms is not None
                    and resolver.resolver_id not in bootstrap_included
                    and measurement.latency_ms is not None
                ):
                    measurement.latency_ms += resolver.bootstrap_ms
                    bootstrap_included.add(resolver.resolver_id)
            measurements.append(measurement)
            done += 1
            sample_ms = measurement.latency_ms if measurement.latency_ms is not None else timeout * 1000.0
            ema_ms = sample_ms if ema_ms is None else (0.2 * sample_ms) + (0.8 * ema_ms)
            remaining = total - done
            eta_s = (ema_ms / 1000.0) * remaining if ema_ms is not None else 0.0
            if show_progress:
                print_status(progress_line(done, total, ema_ms or 0.0, eta_s))
            if pace_ms > 0:
                time.sleep(pace_ms / 1000.0)
    finally:
        doh_client.close()
    if show_progress and total:
        sys.stdout.write("\n")
    return measurements


def choose_baseline_ids(
    requested: List[str],
    resolvers: List[ResolverProfile],
) -> List[str]:
    available_ids = {resolver.resolver_id for resolver in resolvers}
    available_provider_keys = {resolver.provider.lower(): resolver.resolver_id for resolver in resolvers}
    baseline_ids: List[str] = []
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
    return unique


def apply_correctness_validation(
    measurements: List[Measurement],
    baseline_ids: List[str],
) -> None:
    grouped: Dict[Tuple[int, str, str], List[Measurement]] = {}
    for measurement in measurements:
        key = (measurement.pass_index, measurement.domain, measurement.qtype)
        grouped.setdefault(key, []).append(measurement)

    for key, bucket in grouped.items():
        baselines = [m for m in bucket if m.resolver_id in baseline_ids and m.transport_ok]
        baseline_kind = ""
        baseline_fingerprints = {m.answer_fingerprint for m in baselines if m.answer_fingerprint}
        positive_baseline_answers = max((m.answer_count for m in baselines), default=0)
        if baselines:
            counts: Dict[str, int] = {}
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
                elif measurement.qtype in {"HTTPS", "SVCB"} and baseline_fingerprints and measurement.answer_fingerprint not in baseline_fingerprints:
                    measurement.correctness = "content_mismatch"
                else:
                    measurement.correctness = "match"
                continue

            if measurement.semantic_kind == expected_kind:
                measurement.correctness = "match"
            else:
                measurement.correctness = "unchecked"


def aggregate_metrics(measurements: List[Measurement]) -> AggregateMetrics:
    n = len(measurements)
    if n == 0:
        return AggregateMetrics(0, 0.0, 0.0, 0.0, 0.0, 0.0, None, None, None, None, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    latencies = sorted(m.latency_ms for m in measurements if m.transport_ok and m.latency_ms is not None)
    transport_success_pct = sum(1 for m in measurements if m.transport_ok) / n * 100.0
    semantic_success_pct = sum(1 for m in measurements if m.semantic_kind in {"ok", "nxdomain"}) / n * 100.0
    correctness_pct = sum(1 for m in measurements if m.correctness == "match") / n * 100.0
    suspicious_pct = sum(1 for m in measurements if m.correctness in {"rewritten_nxdomain", "content_mismatch", "mismatch"}) / n * 100.0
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
    median_component = 2.0 * (50.0 / (p50 + 25.0))
    stability_component = 2.0 * (20.0 / (jitter + 10.0))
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


def summarize_resolver(profile: ResolverProfile, measurements: List[Measurement]) -> ResolverResult:
    overall = aggregate_metrics(measurements)
    cold = aggregate_metrics([m for m in measurements if m.pass_index == 1])
    warm = aggregate_metrics([m for m in measurements if m.pass_index > 1])
    score = compute_score(overall)
    reasons: List[str] = []
    caveats: List[str] = []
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
    if overall.suspicious_pct > 0 and not caveats:
        caveats.append(f"{overall.suspicious_pct:.0f}% suspicious answers")
    if overall.timeout_pct > 0:
        caveats.append(f"{overall.timeout_pct:.0f}% timeouts")
    if profile.bootstrap_ms is not None:
        caveats.append(f"DoH bootstrap {profile.bootstrap_ms:.0f}ms measured separately")
    return ResolverResult(profile, overall, cold, warm, score, reasons[:3], caveats[:3])


def build_results(resolvers: List[ResolverProfile], measurements: List[Measurement]) -> List[ResolverResult]:
    by_resolver: Dict[str, List[Measurement]] = {}
    resolver_by_id = {resolver.resolver_id: resolver for resolver in resolvers}
    for measurement in measurements:
        by_resolver.setdefault(measurement.resolver_id, []).append(measurement)
    results = [summarize_resolver(resolver_by_id[resolver_id], items) for resolver_id, items in by_resolver.items()]
    results.sort(key=lambda item: item.score, reverse=True)
    return results


def recommend_resolver(results: List[ResolverResult], target_os: str) -> Recommendation:
    if not results:
        return Recommendation(None, "low", [], ["no resolver results"], target_os)
    winner = results[0]
    runner_up = results[1] if len(results) > 1 else None
    confidence = "medium"
    if winner.overall.correctness_pct < 95.0:
        confidence = "low"
    elif runner_up is None:
        confidence = "medium"
    elif winner.score - runner_up.score >= 8 and winner.overall.correctness_pct >= 99.0:
        confidence = "high"
    reasons = [
        f"best score ({winner.score:.1f})",
        f"correctness {winner.overall.correctness_pct:.0f}%",
        f"reachability {winner.overall.transport_success_pct:.0f}%",
    ]
    if winner.overall.p95_ms is not None:
        reasons.append(f"p95 latency {winner.overall.p95_ms:.0f}ms")
    caveats = winner.caveats[:]
    if winner.warm.n == 0:
        caveats.append("warm cache behavior was not measured")
    if winner.profile.family in {"auto", "dual"}:
        caveats.append("family-specific behavior may vary by network path")
    return Recommendation(winner, confidence, reasons[:4], caveats[:4], target_os)


def detect_target_os(override: Optional[str]) -> str:
    if override:
        return override
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "windows":
        return "windows"
    return "linux"


def manual_switch_steps(profile: ResolverProfile, target_os: str) -> List[str]:
    if profile.protocol == "UDP":
        if target_os == "macos":
            return [
                f"Open System Settings > Wi-Fi > Details > DNS and add `{profile.endpoint}`.",
                "Remove slower DNS servers or move the recommended one to the top.",
                "Reconnect Wi-Fi or toggle the interface so cached settings refresh.",
            ]
        if target_os == "windows":
            return [
                "Open Settings > Network & internet > your active adapter > DNS server assignment.",
                f"Choose Manual, enable the address family you use, and set preferred DNS to `{profile.endpoint}`.",
                "Save and flush the resolver cache with `ipconfig /flushdns` in an elevated terminal.",
            ]
        return [
            "Open your active connection settings in NetworkManager or your distro network UI.",
            f"Set DNS server to `{profile.endpoint}` for the active connection.",
            "Reconnect the interface or run `resolvectl flush-caches` if your system uses systemd-resolved.",
        ]
    return [
        f"Use the DoH endpoint `{profile.endpoint}` in application or browser DNS settings.",
        "For system-wide encrypted DNS, use your OS or management profile tooling if it supports custom DoH templates.",
        "If your OS cannot set custom DoH system-wide, prefer the top UDP recommendation for system DNS and use this DoH endpoint in browsers.",
    ]


def render_current_setup(state: SystemState) -> str:
    rows: List[List[str]] = []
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


def results_table(results: List[ResolverResult]) -> str:
    rows: List[List[str]] = []
    for index, result in enumerate(results, start=1):
        rows.append(
            [
                str(index),
                f"{result.score:.1f}",
                result.profile.provider + (" (current)" if result.profile.is_current else ""),
                result.profile.protocol,
                result.profile.family,
                fmt_pct(result.overall.correctness_pct),
                fmt_pct(result.overall.transport_success_pct),
                fmt_ms(result.overall.p95_ms),
                fmt_ms(result.cold.p95_ms),
                fmt_ms(result.warm.p95_ms),
                fmt_pct(result.overall.nx_rewrite_pct),
                "; ".join(result.caveats[:1]) or "—",
            ]
        )
    return make_table(
        ["Rank", "Score", "Resolver", "Proto", "Family", "Correct", "Reach", "p95", "Cold", "Warm", "NXrw", "Caveat"],
        rows,
    )


def bench_rows(results: List[ResolverResult]) -> List[Dict[str, Any]]:
    output: List[Dict[str, Any]] = []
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
            }
        )
    return output


def raw_measurement_rows(measurements: List[Measurement]) -> List[Dict[str, Any]]:
    return [asdict(measurement) for measurement in measurements]


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    commands = {"bench", "recommend", "inspect"}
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
        subparser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Per-query timeout in seconds.")
        subparser.add_argument("--passes", type=int, default=DEFAULT_PASSES, help="Number of passes to run. Pass 1 is cold, later passes are warm.")
        subparser.add_argument("--qtypes", type=str, default=DEFAULT_QTYPES, help="Comma-separated QTYPEs to test.")
        subparser.add_argument("--edns-payload", type=int, default=DEFAULT_EDNS_PAYLOAD, help="EDNS0 UDP payload size.")
        subparser.add_argument("--udp", action="append", default=[], help="Add a custom UDP resolver IP. Repeatable.")
        subparser.add_argument("--doh", action="append", default=[], help="Add a custom DoH resolver URL. Repeatable.")
        subparser.add_argument("--domains", type=int, default=DEFAULT_DOMAINS_COUNT, help="Approximate number of positive domains to include.")
        subparser.add_argument("--seed", type=int, default=None, help="Random seed.")
        subparser.add_argument("--workload", choices=["auto", "browser", "system", "public", "file"], default="auto", help="Workload source.")
        subparser.add_argument("--domains-file", type=str, default=None, help="Read exact workload domains from a file.")
        subparser.add_argument("--family", choices=["auto", "ipv4", "ipv6", "both"], default="auto", help="Filter families when possible.")
        subparser.add_argument("--bootstrap-mode", choices=["measure", "separate", "skip"], default="separate", help="DoH bootstrap handling.")
        subparser.add_argument("--correctness-baseline", action="append", default=[], help="Resolver id or provider name to use as correctness baseline. Repeatable.")
        subparser.add_argument("--pace-ms", type=int, default=DEFAULT_PACE_MS, help="Delay between queries to avoid overloading resolvers.")
        subparser.add_argument("--format", choices=["table", "json"], default="table", help="Output format.")
        subparser.add_argument("--include-current", dest="include_current", action="store_true", default=True, help="Include current system resolver(s).")
        subparser.add_argument("--no-current", dest="include_current", action="store_false", help="Do not include current system resolver(s).")

    bench = subparsers.add_parser("bench", help="Run raw benchmarking.")
    add_common_flags(bench)

    recommend = subparsers.add_parser("recommend", help="Recommend the best resolver for this machine.")
    add_common_flags(recommend)
    recommend.add_argument("--for", dest="target_os", choices=["macos", "linux", "windows"], default=None, help="Render switch guidance for a target OS.")

    inspect = subparsers.add_parser("inspect", help="Inspect the current network and DNS setup.")
    inspect.add_argument("--format", choices=["table", "json"], default="table", help="Output format.")

    return parser.parse_args(argv_list)


def run_bench_or_recommend(args: argparse.Namespace) -> int:
    system_state = discover_system_state()
    qtypes = parse_qtypes(args.qtypes)
    workload, workload_meta = build_workload(args.workload, args.domains_file, qtypes, args.domains, args.seed)
    resolvers = build_resolvers(system_state, args.include_current, args.udp, args.doh, args.family)
    resolvers = apply_bootstrap_measurements(resolvers, args.bootstrap_mode, args.family)
    if not resolvers:
        print("No resolvers available for the requested configuration.", file=sys.stderr)
        return 1

    measurements = run_measurements(
        resolvers=resolvers,
        workload=workload,
        passes=max(1, args.passes),
        timeout=args.timeout,
        edns_payload=args.edns_payload,
        pace_ms=max(0, args.pace_ms),
        seed=args.seed,
        bootstrap_mode=args.bootstrap_mode,
        show_progress=args.format == "table",
    )
    baseline_ids = choose_baseline_ids(args.correctness_baseline, resolvers)
    apply_correctness_validation(measurements, baseline_ids)
    results = build_results(resolvers, measurements)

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
                "switch_steps": manual_switch_steps(recommendation.winner.profile, recommendation.switch_target_os) if recommendation.winner else [],
            }
        print(json.dumps(payload, indent=2))
        return 0

    print(render_current_setup(system_state))
    print("")
    print(
        f"Workload source: {workload_meta['selected_source']} | positives={workload_meta['positive_domains']} "
        f"| nxdomain={workload_meta['nxdomain_cases']} | qtypes={','.join(label for label, _ in qtypes)}"
    )
    print(f"Correctness baselines: {', '.join(baseline_ids) if baseline_ids else 'none'}")
    print("")
    print(results_table(results))

    if args.command == "recommend":
        target_os = detect_target_os(getattr(args, "target_os", None))
        recommendation = recommend_resolver(results, target_os)
        if recommendation.winner:
            print("")
            print("Recommendation")
            print(f"Winner: {recommendation.winner.profile.provider} {recommendation.winner.profile.protocol} ({recommendation.winner.profile.endpoint})")
            print(f"Confidence: {recommendation.confidence}")
            print(f"Why: {', '.join(recommendation.reasons)}")
            if recommendation.caveats:
                print(f"Caveats: {', '.join(recommendation.caveats)}")
            print("")
            print(f"Switch Guidance ({recommendation.switch_target_os})")
            for index, step in enumerate(manual_switch_steps(recommendation.winner.profile, recommendation.switch_target_os), start=1):
                print(f"{index}. {step}")
    return 0


def run_inspect(args: argparse.Namespace) -> int:
    state = discover_system_state()
    if args.format == "json":
        print(json.dumps({"schema_version": 1, "system_state": asdict(state)}, indent=2))
    else:
        print(render_current_setup(state))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.command == "inspect":
        return run_inspect(args)
    return run_bench_or_recommend(args)


if __name__ == "__main__":
    raise SystemExit(main())
