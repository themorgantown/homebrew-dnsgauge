"""Tables, JSON rows, manual switch steps and compare rendering."""

from __future__ import annotations

import platform
from collections.abc import Iterable
from dataclasses import asdict
from typing import Any
from urllib.parse import urlparse

from dnsgauge.models import Measurement, ResolverProfile, ResolverResult, SystemState
from dnsgauge.system import run_command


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
            + (
                " (for example Android Private DNS, or a local stub such as dnsproxy)."
                if profile.protocol == "DoT"
                else " (for example a local stub such as dnsproxy)."
            ),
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
        rows.append(
            [
                resolver.interface or "—",
                resolver.nameserver,
                resolver.family,
                resolver.source or "—",
            ]
        )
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
