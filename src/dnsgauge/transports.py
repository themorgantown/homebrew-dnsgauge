"""DNS transports: UDP/TCP, DoH, DoT, DoH3, DoQ, sessions and DoH bootstrap."""

from __future__ import annotations

import functools
import ipaddress
import socket
import ssl
import time
from dataclasses import replace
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
import httpx

from dnsgauge.models import ENCRYPTED_PROTOCOLS, Measurement, ResolverProfile, WorkloadEntry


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
        bootstrap_ms: float | None = None
        families: tuple[str, ...] = ()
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
            if (
                profile.protocol in ENCRYPTED_PROTOCOLS
                and profile.bootstrap_families
                and family_mode not in profile.bootstrap_families
            ):
                continue
            filtered.append(profile)
        return filtered
    return updated


def make_dns_query(domain: str, qtype_int: int, edns_payload: int) -> dns.message.Message:
    message = dns.message.make_query(domain, dns.rdatatype.RdataType(qtype_int))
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


def _measurement(
    profile: ResolverProfile, entry: WorkloadEntry, qtype_label: str, pass_index: int, **fields: Any
) -> Measurement:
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
        response = (client or httpx.Client(http2=True)).post(
            profile.endpoint, content=query.to_wire(), headers=headers, timeout=timeout
        )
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
    addresses = list(
        dict.fromkeys(
            str(info[4][0])
            for info in socket.getaddrinfo(
                host, port, family, socket.SOCK_STREAM if profile.protocol == "DoT" else socket.SOCK_DGRAM
            )
        )
    )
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
                    query,
                    profile.endpoint,
                    timeout=timeout,
                    session=session[0],
                    bootstrap_address=session[1],
                    http_version=dns.query.HTTPVersion.H3,
                )
            break
        except (dns.exception.Timeout, TimeoutError):
            close_session(sessions.pop(profile.resolver_id, None))
            return make(
                latency_ms=None, transport_ok=False, semantic_kind="timeout", resp_bytes=0, http_version=http_version
            )
        except Exception as exc:
            close_session(sessions.pop(profile.resolver_id, None))
            # dnspython reports a non-2xx DoH3 reply as ValueError("... status code N"); the server answered, so no retry.
            http_error = isinstance(exc, ValueError) and "status code" in str(exc)
            # A reused connection the server closed while idle gets one fresh retry, as HTTP clients do.
            if reused and attempt == 0 and not http_error:
                continue
            kind = "http_err" if http_error else "parse_err" if isinstance(exc, dns.exception.FormError) else "other"
            return make(
                latency_ms=None, transport_ok=False, semantic_kind=kind, resp_bytes=0, http_version=http_version
            )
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
