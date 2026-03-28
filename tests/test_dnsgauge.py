import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dns.rdatatype

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import dnsgauge  # noqa: E402


class ParserTests(unittest.TestCase):
    def test_parse_resolvectl_status(self) -> None:
        sample = """
Global
       DNS Servers: 1.1.1.1 9.9.9.9

Link 2 (en0)
    Current Scopes: DNS
    Current DNS Server: 1.1.1.1
    DNS Servers: 1.1.1.1 9.9.9.9
    DNS Domain: example.internal ~corp
"""
        state = dnsgauge.parse_resolvectl_status(sample)
        self.assertEqual(state.os_name, "linux")
        self.assertEqual(state.active_interface, "en0")
        self.assertTrue(any(r.nameserver == "1.1.1.1" for r in state.resolvers))
        self.assertIn("example.internal", state.search_domains)
        self.assertTrue(state.split_dns)

    def test_parse_windows_dns_json(self) -> None:
        payload = json.dumps(
            [
                {
                    "InterfaceAlias": "Ethernet",
                    "AddressFamily": 2,
                    "ServerAddresses": ["1.1.1.1"],
                }
            ]
        )
        state = dnsgauge.parse_windows_dns_json(payload)
        self.assertEqual(state.os_name, "windows")
        self.assertEqual(state.active_interface, "Ethernet")
        self.assertEqual(state.resolvers[0].family, "ipv4")


class WorkloadTests(unittest.TestCase):
    def test_domains_file_takes_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "domains.txt"
            path.write_text("example.org\nexample.net\n")
            with mock.patch.object(dnsgauge, "load_browser_domains", return_value=["browser.example"]):
                entries, meta = dnsgauge.build_workload(
                    workload_mode="auto",
                    domains_file=str(path),
                    qtypes=[("A", int(dns.rdatatype.A))],
                    limit=2,
                    seed=7,
                )
        positive_domains = [entry.domain for entry in entries if entry.expectation == "positive"]
        self.assertEqual(set(positive_domains), {"example.org", "example.net"})
        self.assertEqual(meta["selected_source"], "file")


class ScoringTests(unittest.TestCase):
    def test_fast_but_wrong_loses_to_slightly_slower_correct_resolver(self) -> None:
        wrong = dnsgauge.AggregateMetrics(
            n=10,
            transport_success_pct=100.0,
            semantic_success_pct=100.0,
            correctness_pct=70.0,
            suspicious_pct=30.0,
            timeout_pct=0.0,
            p50_ms=10.0,
            p95_ms=15.0,
            p99_ms=20.0,
            jitter_ms=2.0,
            nx_rewrite_pct=20.0,
            empty_answer_pct=0.0,
            servfail_pct=0.0,
            trunc_pct=0.0,
            tcpfb_pct=0.0,
            http_err_pct=0.0,
            parse_err_pct=0.0,
        )
        correct = dnsgauge.AggregateMetrics(
            n=10,
            transport_success_pct=100.0,
            semantic_success_pct=100.0,
            correctness_pct=100.0,
            suspicious_pct=0.0,
            timeout_pct=0.0,
            p50_ms=20.0,
            p95_ms=30.0,
            p99_ms=35.0,
            jitter_ms=3.0,
            nx_rewrite_pct=0.0,
            empty_answer_pct=0.0,
            servfail_pct=0.0,
            trunc_pct=0.0,
            tcpfb_pct=0.0,
            http_err_pct=0.0,
            parse_err_pct=0.0,
        )
        self.assertGreater(dnsgauge.compute_score(correct), dnsgauge.compute_score(wrong))

    def test_correctness_validation_marks_nxdomain_rewrite(self) -> None:
        baseline = dnsgauge.Measurement(
            resolver_id="baseline",
            provider="Baseline",
            protocol="UDP",
            endpoint="1.1.1.1",
            domain="dnsgauge-test.invalid",
            qtype="A",
            pass_index=1,
            pass_label="cold",
            expectation="nxdomain",
            latency_ms=10.0,
            transport_ok=True,
            semantic_kind="nxdomain",
            resp_bytes=20,
        )
        rewritten = dnsgauge.Measurement(
            resolver_id="candidate",
            provider="Candidate",
            protocol="UDP",
            endpoint="9.9.9.9",
            domain="dnsgauge-test.invalid",
            qtype="A",
            pass_index=1,
            pass_label="cold",
            expectation="nxdomain",
            latency_ms=5.0,
            transport_ok=True,
            semantic_kind="ok",
            resp_bytes=40,
            answer_count=1,
            answer_fingerprint="A:203.0.113.10",
        )
        dnsgauge.apply_correctness_validation([baseline, rewritten], ["baseline"])
        self.assertEqual(rewritten.correctness, "rewritten_nxdomain")


class JsonContractTests(unittest.TestCase):
    def test_inspect_json_contract(self) -> None:
        with mock.patch.object(
            dnsgauge,
            "discover_system_state",
            return_value=dnsgauge.SystemState(
                os_name="linux",
                active_interface="eth0",
                resolvers=[dnsgauge.SystemResolver("1.1.1.1", "ipv4", "eth0", "test")],
            ),
        ):
            with mock.patch("sys.stdout.write") as write:
                rc = dnsgauge.main(["inspect", "--format", "json"])
        self.assertEqual(rc, 0)
        output = "".join(call.args[0] for call in write.call_args_list)
        payload = json.loads(output)
        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["system_state"]["active_interface"], "eth0")


class VersionTests(unittest.TestCase):
    def test_cli_version_matches_pyproject(self) -> None:
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject.read_text(), re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(dnsgauge.VERSION, match.group(1))


if __name__ == "__main__":
    unittest.main()
