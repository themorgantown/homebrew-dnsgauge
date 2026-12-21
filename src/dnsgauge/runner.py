"""Measurement scheduler: workers, pacing, circuit breaker and progress."""

from __future__ import annotations

import random
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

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

from dnsgauge.models import (
    DEFAULT_MAX_CONSECUTIVE_FAILURES,
    DEFAULT_WORKERS,
    ENCRYPTED_PROTOCOLS,
    Measurement,
    ResolverProfile,
    ResolverStats,
    WorkloadEntry,
)
from dnsgauge.transports import _measurement, close_session, doh_query, session_query, udp_query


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

    def run_resolver(
        resolver: ResolverProfile, tasks: list[tuple[int, WorkloadEntry, tuple[str, int]]]
    ) -> list[Measurement]:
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
            return session_query(
                resolver, entry, label, value, timeout, edns_payload, sessions, pass_index, time_connect=priming
            )

        def pace() -> None:
            if pace_ms > 0:
                time.sleep(pace_ms / 1000.0)

        try:
            if resolver.protocol in ENCRYPTED_PROTOCOLS and tasks and not stop.is_set():
                # Pays for the handshake up front; not a measurement.
                priming = query(
                    0, WorkloadEntry(".", [], "positive", "setup"), ("NS", int(dns.rdatatype.NS)), priming=True
                )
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
                            resolver,
                            entry,
                            qtype[0],
                            pass_index,
                            latency_ms=None,
                            transport_ok=False,
                            semantic_kind="skipped",
                            resp_bytes=0,
                        )
                        for pass_index, entry, qtype in tasks[index + 1 :]
                    ]
                    measurements.extend(skipped)
                    advance(len(skipped))
                    break
            if dnssec_check and not state.circuit_failures and not stop.is_set():
                # dnssec-failed.org is signed wrongly on purpose: only a validating resolver answers SERVFAIL. Not a measurement.
                probe = query(
                    0, WorkloadEntry("dnssec-failed.org", [], "positive", "dnssec"), ("A", int(dns.rdatatype.A))
                )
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
