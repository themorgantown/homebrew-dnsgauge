"""Argument parsing, subcommands and main()."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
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
    DEFAULT_DOMAINS_COUNT,
    DEFAULT_EDNS_PAYLOAD,
    DEFAULT_MAX_CONSECUTIVE_FAILURES,
    DEFAULT_PACE_MS,
    DEFAULT_PASSES,
    DEFAULT_QTYPES,
    DEFAULT_TIMEOUT,
    DEFAULT_WORKERS,
    PROTOCOLS,
    QUIC_PROTOCOLS,
    VERSION,
    ResolverStats,
)
from dnsgauge.render import (
    bench_rows,
    compare_rows,
    detect_target_os,
    fmt_ms,
    fmt_pct,
    make_table,
    manual_switch_steps,
    raw_measurement_rows,
    render_current_setup,
    results_table,
)
from dnsgauge.runner import run_measurements
from dnsgauge.scoring import apply_correctness_validation, build_results, recommend_resolver
from dnsgauge.system import discover_system_state
from dnsgauge.transports import apply_bootstrap_measurements
from dnsgauge.workload import (
    PROVIDER_NAMES,
    build_resolvers,
    build_workload,
    choose_baseline_ids,
    filter_providers,
    parse_qtypes,
)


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
        if (
            parsed.scheme != scheme
            or not parsed.hostname
            or port == -1
            or parsed.path not in ("", "/")
            or parsed.query
            or "@" in parsed.netloc
        ):
            raise argparse.ArgumentTypeError(
                f"invalid {label} server {value!r}: expected HOST[:PORT] or {scheme}://HOST[:PORT]"
            )
        return f"{scheme}://{parsed.netloc}"

    return convert


dot_arg = _host_port_arg("tls", "DoT")


doq_arg = _host_port_arg("quic", "DoQ")


def providers_arg(value: str) -> list[str]:
    chosen = [part.strip().lower() for part in value.split(",") if part.strip()]
    unknown = [part for part in chosen if part not in PROVIDER_NAMES]
    if not chosen or unknown:
        raise argparse.ArgumentTypeError(
            f"invalid providers {value!r}: expected a comma list of {','.join(PROVIDER_NAMES)}"
        )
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
        subparser.add_argument(
            "--timeout", type=positive_float, default=DEFAULT_TIMEOUT, help="Per-query timeout in seconds."
        )
        subparser.add_argument(
            "--passes",
            type=positive_int,
            default=DEFAULT_PASSES,
            help="Number of passes to run. Pass 1 is cold, later passes are warm.",
        )
        subparser.add_argument(
            "--qtypes", type=qtypes_arg, default=DEFAULT_QTYPES, help="Comma-separated QTYPEs to test."
        )
        subparser.add_argument(
            "--edns-payload", type=edns_payload_arg, default=DEFAULT_EDNS_PAYLOAD, help="EDNS0 UDP payload size."
        )
        subparser.add_argument(
            "--udp", type=ip_arg, action="append", default=[], help="Add a custom UDP resolver IP. Repeatable."
        )
        subparser.add_argument(
            "--doh", type=https_url_arg, action="append", default=[], help="Add a custom DoH resolver URL. Repeatable."
        )
        subparser.add_argument(
            "--dot",
            type=dot_arg,
            action="append",
            default=[],
            help="Add a custom DoT server, HOST[:PORT] or tls://HOST[:PORT]. Repeatable.",
        )
        subparser.add_argument(
            "--doh3",
            type=https_url_arg,
            action="append",
            default=[],
            help="Add a custom DoH3 URL (https://...). Repeatable; needs aioquic.",
        )
        subparser.add_argument(
            "--doq",
            type=doq_arg,
            action="append",
            default=[],
            help="Add a custom DoQ server, HOST[:PORT] or quic://HOST[:PORT]. Repeatable; needs aioquic.",
        )
        subparser.add_argument(
            "--providers",
            type=providers_arg,
            default=None,
            help=f"Only test these providers, comma-separated and case-insensitive: {','.join(PROVIDER_NAMES)}.",
        )
        subparser.add_argument(
            "--protocols",
            type=protocols_arg,
            default=list(PROTOCOLS),
            help="Comma-separated transports to test: udp,doh,dot,doh3,doq. DoH3 and DoQ need aioquic.",
        )
        subparser.add_argument(
            "--domains",
            type=positive_int,
            default=DEFAULT_DOMAINS_COUNT,
            help="Approximate number of positive domains to include.",
        )
        subparser.add_argument("--seed", type=int, default=None, help="Random seed.")
        subparser.add_argument(
            "--workload",
            choices=["auto", "browser", "system", "public", "file"],
            default="public",
            help="Workload source (default public). auto and browser read local browser history and send those hostnames to every tested resolver.",
        )
        subparser.add_argument(
            "--domains-file", type=str, default=None, help="Read exact workload domains from a file."
        )
        subparser.add_argument(
            "--family", choices=["auto", "ipv4", "ipv6", "both"], default="auto", help="Filter families when possible."
        )
        subparser.add_argument(
            "--bootstrap-mode",
            choices=["measure", "separate", "skip"],
            default="separate",
            help="Hostname bootstrap timing for DoH, DoT, DoH3 and DoQ: skip it, or report it separately (measure is the same as separate).",
        )
        subparser.add_argument(
            "--correctness-baseline",
            action="append",
            default=[],
            help="Resolver id or provider name to use as correctness baseline. Repeatable.",
        )
        subparser.add_argument(
            "--pace-ms",
            type=non_negative_int,
            default=DEFAULT_PACE_MS,
            help="Delay between queries to the same resolver, to avoid overloading it.",
        )
        subparser.add_argument(
            "--workers",
            type=positive_int,
            default=DEFAULT_WORKERS,
            help="Resolvers benchmarked in parallel; 1 is sequential.",
        )
        subparser.add_argument(
            "--max-consecutive-failures",
            type=non_negative_int,
            default=DEFAULT_MAX_CONSECUTIVE_FAILURES,
            help="Stop querying a resolver after this many transport failures in a row; 0 disables.",
        )
        subparser.add_argument(
            "--no-dnssec-check",
            dest="dnssec_check",
            action="store_false",
            help="Skip the per-resolver DNSSEC validation probe (one query for dnssec-failed.org).",
        )
        subparser.add_argument("--format", choices=["table", "json"], default="table", help="Output format.")
        subparser.add_argument(
            "--verbose",
            action="store_true",
            help="Table: also show jitter, setup ms, DNSSEC, timeouts, filtered and policy.",
        )
        subparser.add_argument(
            "--output", metavar="PATH", default=None, help="Write the report to PATH instead of stdout."
        )
        subparser.add_argument(
            "--quiet",
            action="store_true",
            help="Suppress the progress line and informational notes; errors still print.",
        )
        subparser.add_argument(
            "--include-current",
            dest="include_current",
            action="store_true",
            default=True,
            help="Include current system resolver(s).",
        )
        subparser.add_argument(
            "--no-current",
            dest="include_current",
            action="store_false",
            help="Do not include current system resolver(s).",
        )

    bench = subparsers.add_parser("bench", help="Run raw benchmarking.")
    add_common_flags(bench)

    recommend = subparsers.add_parser("recommend", help="Recommend the best resolver for this machine.")
    add_common_flags(recommend)
    recommend.add_argument(
        "--for",
        dest="target_os",
        choices=["macos", "linux", "windows"],
        default=None,
        help="Render switch guidance for a target OS.",
    )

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
            print(
                "Note: skipping DoH3 and DoQ; install aioquic to test them: pip install 'dnsgauge[quic]'.",
                file=sys.stderr,
            )
        protocols = [name for name in protocols if name not in QUIC_PROTOCOLS]
    resolvers = build_resolvers(
        system_state,
        args.include_current,
        args.udp,
        args.doh,
        args.family,
        protocols,
        custom_dot=args.dot,
        custom_doh3=args.doh3,
        custom_doq=args.doq,
    )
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
                "switch_steps": manual_switch_steps(
                    recommendation.winner.profile, recommendation.switch_target_os, system_state.active_interface
                )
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
            out(
                f"{label}: {recommendation.winner.profile.provider} {recommendation.winner.profile.protocol} ({recommendation.winner.profile.endpoint})"
            )
            out(f"Confidence: {recommendation.confidence}")
            out(f"Why: {', '.join(recommendation.reasons)}")
            if recommendation.caveats:
                out(f"Caveats: {', '.join(recommendation.caveats)}")
            if not recommendation.keep_current:
                out("")
                out(f"Switch Guidance ({recommendation.switch_target_os})")
                for index, step in enumerate(
                    manual_switch_steps(
                        recommendation.winner.profile, recommendation.switch_target_os, system_state.active_interface
                    ),
                    start=1,
                ):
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
            num(row["score_a"]),
            num(row["score_b"]),
            num(row["score_delta"], True),
            fmt_ms(row["p95_a"]),
            fmt_ms(row["p95_b"]),
            "—" if row["p95_delta"] is None else f"{row['p95_delta']:+.0f}",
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
