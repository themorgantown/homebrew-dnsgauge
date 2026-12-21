"""Correctness validation, aggregation, scoring and recommendation."""

from __future__ import annotations

import ipaddress
import statistics

from dnsgauge.models import (
    FILTERING_POLICIES,
    AggregateMetrics,
    Measurement,
    Recommendation,
    ResolverProfile,
    ResolverResult,
    ResolverStats,
)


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


CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _addresses(fingerprint: str, qtype: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    prefix = qtype + ":"
    addresses = []
    for record in fingerprint.split("|"):
        try:
            addresses.append(ipaddress.ip_address(record[len(prefix) :])) if record.startswith(prefix) else None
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
                elif (
                    baseline_public
                    and (addrs := _addresses(measurement.answer_fingerprint, measurement.qtype))
                    and all(map(_is_sinkhole_address, addrs))
                ):
                    measurement.correctness = "blocked"
                elif (
                    measurement.qtype in {"HTTPS", "SVCB"}
                    and baseline_fingerprints
                    and measurement.answer_fingerprint not in baseline_fingerprints
                ):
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
    filtered = [
        m
        for m in measurements
        if m.policy in FILTERING_POLICIES
        and (m.correctness == "blocked" or (m.correctness == "mismatch" and m.semantic_kind == "nxdomain"))
    ]
    filtered_pct = len(filtered) / n * 100.0
    suspicious_pct = (
        (
            sum(
                1
                for m in measurements
                if m.correctness in {"rewritten_nxdomain", "content_mismatch", "mismatch", "blocked"}
            )
            - len(filtered)
        )
        / n
        * 100.0
    )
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


def summarize_resolver(
    profile: ResolverProfile, measurements: list[Measurement], stats: ResolverStats | None = None
) -> ResolverResult:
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
    results = [
        summarize_resolver(resolver_by_id[resolver_id], items, (stats or {}).get(resolver_id))
        for resolver_id, items in by_resolver.items()
    ]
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
            + (
                "the best score"
                if current is winner
                else f"within 3 points and 5 ms p95 of the best ({winner.profile.provider} {winner.profile.protocol})"
            ),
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
