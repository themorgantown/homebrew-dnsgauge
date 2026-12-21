"""Domain workload and resolver-set construction."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import platform
import random
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.quic
import dns.rcode
import dns.rdatatype
import dns.resolver

from dnsgauge.models import (
    DEFAULT_BASELINE_IDS,
    DEFAULT_RESOLVERS,
    PROTOCOLS,
    PUBLIC_POSITIVE_DOMAINS,
    ResolverProfile,
    SystemState,
    WorkloadEntry,
)
from dnsgauge.system import run_command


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
                (
                    "brave",
                    str(home / "Library/Application Support/BraveSoftware/Brave-Browser/Default/History"),
                    "chrome",
                ),
                ("safari", str(home / "Library/Safari/History.db"), "safari"),
            ]
        )
        candidates.extend(
            (f"firefox:{p.name}", str(p / "places.sqlite"), "firefox")
            for p in (home / "Library/Application Support/Firefox/Profiles").glob("*")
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
        candidates.extend(
            (f"firefox:{p.name}", str(p / "places.sqlite"), "firefox")
            for p in (roaming / "Mozilla/Firefox/Profiles").glob("*.default*")
        )
    else:
        candidates.extend(
            [
                ("chrome", str(home / ".config/google-chrome/Default/History"), "chrome"),
                ("chromium", str(home / ".config/chromium/Default/History"), "chrome"),
            ]
        )
        candidates.extend(
            (f"firefox:{p.name}", str(p / "places.sqlite"), "firefox")
            for p in (home / ".mozilla/firefox").glob("*.default*")
        )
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
        resolvers = [
            replace(profile, family=family_mode) if profile.family == "auto" else profile for profile in resolvers
        ]
    return [profile for profile in resolvers if profile.protocol in protocols]


PROVIDER_NAMES = sorted({profile.provider.lower() for profile in DEFAULT_RESOLVERS} | {"current", "custom"})


def filter_providers(resolvers: list[ResolverProfile], names: Sequence[str] | None) -> list[ResolverProfile]:
    if not names:
        return resolvers
    return [r for r in resolvers if r.provider.lower() in names or (r.is_current and "current" in names)]


def choose_baseline_ids(
    requested: list[str],
    resolvers: list[ResolverProfile],
) -> list[str]:
    available_ids = {resolver.resolver_id for resolver in resolvers}
    # A provider name keeps meaning its UDP/DoH resolver (the last one wins); newer transports only fill gaps.
    # Within those, IPv6 sorts first so that adding it does not move a provider name off IPv4.
    by_legacy_last = sorted(
        resolvers, key=lambda resolver: (resolver.protocol in {"UDP", "DoH"}, resolver.family != "ipv6")
    )
    available_provider_keys = {resolver.provider.lower(): resolver.resolver_id for resolver in by_legacy_last}
    baseline_ids: list[str] = []
    for token in requested or list(DEFAULT_BASELINE_IDS):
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
