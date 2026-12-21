"""OS resolver, VPN and split-DNS discovery."""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.quic
import dns.rcode
import dns.rdatatype
import dns.resolver

from dnsgauge.models import SystemResolver, SystemState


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
            state = SystemState(
                os_name="linux", resolvers=parse_resolv_conf(resolv_conf.read_text() if resolv_conf.exists() else "")
            )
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
            for nameserver in map(str, default_resolver.nameservers):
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
