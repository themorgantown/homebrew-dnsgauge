import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dns.flags
import dns.message
import dns.rdatatype
import httpx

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


def make_measurement(resolver_id="r", expectation="positive", qtype="A", semantic_kind="ok", transport_ok=True, **kw):
    fields = dict(
        provider="P",
        protocol="UDP",
        endpoint="1.1.1.1",
        domain="example.com",
        pass_index=1,
        pass_label="cold",
        latency_ms=10.0,
        resp_bytes=20,
    )
    fields.update(kw)
    return dnsgauge.Measurement(
        resolver_id=resolver_id,
        expectation=expectation,
        qtype=qtype,
        semantic_kind=semantic_kind,
        transport_ok=transport_ok,
        **fields,
    )


SCUTIL_SAMPLE = """DNS configuration

resolver #1
  search domain[0] : example.test
  nameserver[0] : 192.0.2.53
  nameserver[1] : 192.0.2.54
  flags    : Request A records, Request AAAA records
  reach    : 0x00030002 (Reachable,Local Address,Directly Reachable Address)

resolver #2
  domain   : corp.example
  nameserver[0] : 10.9.9.9
  flags    : Supplemental, Request A records
  reach    : 0x00030002 (Reachable)
  order    : 104200

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : example.test
  nameserver[0] : 192.0.2.53
  if_index : 15 (en0)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00000002 (Reachable)

resolver #2
  nameserver[0] : 198.51.100.1
  if_index : 16 (en1)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)
"""


class SystemParserTests(unittest.TestCase):
    def test_scutil_general_blocks_with_scoped_interface(self) -> None:
        state = dnsgauge.parse_scutil_dns(SCUTIL_SAMPLE)
        self.assertEqual([r.nameserver for r in state.resolvers], ["192.0.2.53", "192.0.2.54"])
        self.assertEqual(state.resolvers[0].interface, "en0")
        self.assertEqual(state.resolvers[1].interface, "en0")  # falls back to first scoped block
        self.assertEqual(state.active_interface, "en0")
        self.assertEqual(state.search_domains, ["example.test"])

    def test_scutil_scoped_only_fallback(self) -> None:
        scoped_only = SCUTIL_SAMPLE[SCUTIL_SAMPLE.index("DNS configuration (for scoped queries)"):]
        state = dnsgauge.parse_scutil_dns(scoped_only)
        self.assertEqual([(r.nameserver, r.interface) for r in state.resolvers], [("192.0.2.53", "en0"), ("198.51.100.1", "en1")])

    def test_resolvectl_tokenizes_servers(self) -> None:
        sample = """Link 2 (eth0)
    DNS Servers: 1.1.1.1#cloudflare-dns.com fe80::1%2
                 9.9.9.9
    DNS Domain: example.test
"""
        state = dnsgauge.parse_resolvectl_status(sample)
        self.assertEqual([r.nameserver for r in state.resolvers], ["1.1.1.1", "fe80::1", "9.9.9.9"])
        self.assertEqual(state.search_domains, ["example.test"])

    def test_resolvectl_ignores_fallback_servers(self) -> None:
        sample = """Global
Fallback DNS Servers: 1.1.1.1#cloudflare-dns.com 8.8.8.8
                      9.9.9.10

Link 2 (eth0)
    Current DNS Server: 192.168.1.1
           DNS Servers: 192.168.1.1
"""
        state = dnsgauge.parse_resolvectl_status(sample)
        self.assertEqual([(r.nameserver, r.interface) for r in state.resolvers], [("192.168.1.1", "eth0")])

    def test_resolv_conf_tabs_and_comments(self) -> None:
        contents = "# nameserver 8.8.8.8\nnameserver\t1.1.1.1\n  nameserver   9.9.9.9 # note\n; nameserver 4.4.4.4\n"
        self.assertEqual([r.nameserver for r in dnsgauge.parse_resolv_conf(contents)], ["1.1.1.1", "9.9.9.9"])


class HostnameTests(unittest.TestCase):
    def test_clean_hostname(self) -> None:
        for value in ["localhost", "1.2.3.4", "a..com", "a" * 64 + ".com", ""]:
            with self.subTest(value=value):
                self.assertIsNone(dnsgauge.clean_hostname(value))
        self.assertEqual(dnsgauge.clean_hostname("Example.COM."), "example.com")

    def test_clean_hostname_public_only(self) -> None:
        for value in ["printer.local", "nas.lan", "x.internal", "x.home.arpa", "x.localdomain", "a.b.local"]:
            with self.subTest(value=value):
                self.assertIsNone(dnsgauge.clean_hostname(value, public_only=True))
                self.assertEqual(dnsgauge.clean_hostname(value), value)

    def test_extract_hostnames_drops_internal(self) -> None:
        text = "http://printer.local/x https://example.com/a https://nas.lan https://1.2.3.4/"
        self.assertEqual(dnsgauge.extract_hostnames_from_text(text), ["example.com"])

    def test_load_domains_file_comments_and_internal_kept(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "d.txt"
            path.write_text("# header\nexample.com extra words\nnas.lan # mine\nbad..com\nnodot\n  \n")
            self.assertEqual(dnsgauge.load_domains_file(str(path), limit=10), ["example.com", "nas.lan"])

    def test_build_workload_filters_invalid(self) -> None:
        with mock.patch.object(dnsgauge, "load_browser_domains", return_value=["a..com", "good.example", "1.2.3.4"]):
            entries, _ = dnsgauge.build_workload("browser", None, [("A", 1)], 5, 1)
        self.assertEqual([e.domain for e in entries if e.expectation == "positive"], ["good.example"])


class QueryMappingTests(unittest.TestCase):
    profile = dnsgauge.ResolverProfile("p-udp", "Prov", "UDP", "192.0.2.1", "ipv4", bootstrap_ms=7.0)
    entry = dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "public")

    def udp(self):
        return dnsgauge.udp_query(self.profile, self.entry, "A", 1, 1.0, 1232, 2)

    def test_udp_timeout(self) -> None:
        with mock.patch("dns.query.udp", side_effect=dns.exception.Timeout()):
            m = self.udp()
        self.assertIsNone(m.latency_ms)
        self.assertEqual((m.semantic_kind, m.transport_ok), ("timeout", False))
        self.assertEqual((m.pass_label, m.bootstrap_ms, m.endpoint, m.expectation), ("warm", 7.0, "192.0.2.1", "positive"))

    def test_udp_oserror(self) -> None:
        with mock.patch("dns.query.udp", side_effect=OSError("boom")):
            m = self.udp()
        self.assertEqual((m.semantic_kind, m.transport_ok, m.latency_ms), ("other", False, None))

    def _truncated(self):
        resp = dns.message.make_query("example.com", "A")
        resp.flags |= dns.flags.TC
        return resp

    def test_tcp_fallback_latency_includes_udp_leg(self) -> None:
        tcp_resp = dns.message.make_query("example.com", "A")
        with mock.patch("dns.query.udp", return_value=self._truncated()), mock.patch("dns.query.tcp", return_value=tcp_resp), mock.patch(
            "time.perf_counter", side_effect=[0.0, 1.0, 3.0]
        ):
            m = self.udp()
        self.assertTrue(m.tcp_fallback and m.transport_ok and m.trunc)
        self.assertAlmostEqual(m.latency_ms, 3000.0)

    def test_tcp_fallback_failure(self) -> None:
        with mock.patch("dns.query.udp", return_value=self._truncated()), mock.patch("dns.query.tcp", side_effect=OSError()), mock.patch(
            "time.perf_counter", side_effect=[0.0, 1.0, 5.0]
        ):
            m = self.udp()
        self.assertFalse(m.transport_ok)
        self.assertTrue(m.tcp_fallback)
        self.assertAlmostEqual(m.latency_ms, 5000.0)

    def doh(self, **post_kwargs):
        client = mock.Mock()
        client.post.configure_mock(**post_kwargs)
        return dnsgauge.doh_query(self.profile, self.entry, "A", 1, 1.0, 1232, client, 1)

    def test_doh_http_error(self) -> None:
        m = self.doh(return_value=mock.Mock(status_code=503, content=b"x", http_version="HTTP/2"))
        self.assertEqual((m.semantic_kind, m.transport_ok, m.http_version), ("http_err", False, "HTTP/2"))

    def test_doh_timeout(self) -> None:
        m = self.doh(side_effect=httpx.TimeoutException("t"))
        self.assertEqual((m.semantic_kind, m.latency_ms), ("timeout", None))

    def test_doh_garbage_body(self) -> None:
        m = self.doh(return_value=mock.Mock(status_code=200, content=b"\x00garbage", http_version="HTTP/2"))
        self.assertEqual((m.semantic_kind, m.transport_ok), ("parse_err", False))

    def test_doh_success(self) -> None:
        body = dns.message.make_query("example.com", "A").to_wire()
        m = self.doh(return_value=mock.Mock(status_code=200, content=body, http_version="HTTP/2"))
        self.assertTrue(m.transport_ok)
        self.assertEqual(m.pass_label, "cold")


class SessionQueryTests(unittest.TestCase):
    entry = dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "public")
    dot = dnsgauge.ResolverProfile("x-dot", "X", "DoT", "tls://dns.example")
    doh3 = dnsgauge.ResolverProfile("x-doh3", "X", "DoH3", "https://dns.example/dns-query")
    doq = dnsgauge.ResolverProfile("x-doq", "X", "DoQ", "quic://dns.example")

    def run_query(self, profile, sessions):
        return dnsgauge.session_query(profile, self.entry, "A", 1, 1.0, 1232, sessions, 1)

    def response(self):
        return dns.message.make_response(dns.message.make_query("example.com", "A"))

    def test_dot_reuses_open_session(self) -> None:
        sock = mock.Mock()
        sock.getpeername.return_value = ("192.0.2.1", 853)
        sessions = {}
        with mock.patch.object(dnsgauge, "open_session", return_value=sock) as opener, mock.patch("dns.query.tls", return_value=self.response()) as tls:
            first = self.run_query(self.dot, sessions)
            second = self.run_query(self.dot, sessions)
        opener.assert_called_once()
        self.assertTrue(first.transport_ok and second.transport_ok)
        self.assertIs(tls.call_args.kwargs["sock"], sock)
        self.assertIs(sessions["x-dot"], sock)

    def test_stale_reused_session_retries_once_with_fresh_connection(self) -> None:
        stale, fresh = mock.Mock(), mock.Mock()
        fresh.getpeername.return_value = ("192.0.2.1", 853)
        stale.getpeername.return_value = ("192.0.2.1", 853)
        sessions = {"x-dot": stale}
        with mock.patch.object(dnsgauge, "open_session", return_value=fresh), mock.patch("dns.query.tls", side_effect=[EOFError(), self.response()]):
            m = self.run_query(self.dot, sessions)
        self.assertTrue(m.transport_ok)
        stale.close.assert_called_once()
        self.assertIs(sessions["x-dot"], fresh)

    def test_fresh_session_failure_is_not_retried(self) -> None:
        sessions = {}
        with mock.patch.object(dnsgauge, "open_session", side_effect=OSError("refused")) as opener:
            m = self.run_query(self.dot, sessions)
        opener.assert_called_once()
        self.assertEqual((m.semantic_kind, m.transport_ok, m.latency_ms), ("other", False, None))
        self.assertEqual(sessions, {})

    def test_timeout_drops_session_without_retry(self) -> None:
        conn = (mock.Mock(), "192.0.2.1")
        sessions = {"x-doq": conn}
        with mock.patch("dns.query.quic", side_effect=dns.exception.Timeout()) as quic:
            m = self.run_query(self.doq, sessions)
        quic.assert_called_once()
        self.assertEqual((m.semantic_kind, m.latency_ms), ("timeout", None))
        self.assertEqual(sessions, {})

    def test_doh3_passes_bootstrap_address_and_labels_http3(self) -> None:
        conn = (mock.Mock(), "192.0.2.1")
        with mock.patch("dns.query.https", return_value=self.response()) as https:
            m = self.run_query(self.doh3, {"x-doh3": conn})
        self.assertEqual(https.call_args.kwargs["bootstrap_address"], "192.0.2.1")
        self.assertIs(https.call_args.kwargs["session"], conn[0])
        self.assertEqual(https.call_args.kwargs["http_version"], dns.query.HTTPVersion.H3)
        self.assertEqual((m.http_version, m.protocol), ("HTTP/3", "DoH3"))

    def test_doq_success_uses_stored_connection(self) -> None:
        conn = (mock.Mock(), "192.0.2.1")
        with mock.patch("dns.query.quic", return_value=self.response()) as quic:
            m = self.run_query(self.doq, {"x-doq": conn})
        self.assertIs(quic.call_args.kwargs["connection"], conn[0])
        self.assertEqual((m.transport_ok, m.http_version), (True, ""))

    def test_doh3_http_status_is_http_err_without_retry(self) -> None:
        conn = (mock.Mock(), "192.0.2.1")
        sessions = {"x-doh3": conn}
        error = ValueError("192.0.2.1 responded with status code 503\nResponse body: b''")
        with mock.patch("dns.query.https", side_effect=error) as https, mock.patch.object(dnsgauge, "open_session") as opener:
            m = self.run_query(self.doh3, sessions)
        https.assert_called_once()
        opener.assert_not_called()
        self.assertEqual((m.semantic_kind, m.transport_ok), ("http_err", False))

    def test_open_session_honours_family_and_falls_back(self) -> None:
        profile = dnsgauge.ResolverProfile("x-doq", "X", "DoQ", "quic://dns.example", family="ipv4")
        infos = [(2, 1, 6, "", ("192.0.2.1", 853)), (2, 1, 6, "", ("192.0.2.2", 853))]
        manager = mock.Mock()
        manager.connect.side_effect = [OSError("unreachable"), "conn"]
        with mock.patch("socket.getaddrinfo", return_value=infos) as gai, mock.patch("dns.quic.SyncQuicManager", return_value=manager, create=True):
            session = dnsgauge.open_session(profile, 1.0)
        self.assertEqual(gai.call_args.args[2], dnsgauge.socket.AF_INET)
        self.assertEqual(session, ("conn", "192.0.2.2"))

    def test_close_session_closes_quic_connection(self) -> None:
        conn = mock.Mock()
        dnsgauge.close_session((conn, "192.0.2.1"))
        conn.close.assert_called_once()

    def test_run_measurements_closes_sessions(self) -> None:
        sock = mock.Mock()
        sock.getpeername.return_value = ("192.0.2.1", 853)
        with mock.patch.object(dnsgauge, "open_session", return_value=sock), mock.patch("dns.query.tls", return_value=self.response()), mock.patch("time.sleep"):
            measurements = dnsgauge.run_measurements(
                [self.dot], [self.entry], passes=2, timeout=1.0, edns_payload=1232, pace_ms=0, seed=1, bootstrap_mode="skip", show_progress=False
            )
        self.assertEqual([m.protocol for m in measurements], ["DoT", "DoT"])
        sock.close.assert_called_once()


class HelperTests(unittest.TestCase):
    def test_percentile(self) -> None:
        self.assertIsNone(dnsgauge.percentile([], 50))
        self.assertEqual(dnsgauge.percentile([1.0, 2.0, 3.0], 0), 1.0)
        self.assertEqual(dnsgauge.percentile([1.0, 2.0, 3.0], 100), 3.0)
        self.assertAlmostEqual(dnsgauge.percentile([10.0, 20.0], 50), 15.0)
        self.assertAlmostEqual(dnsgauge.percentile([10.0, 20.0, 30.0, 40.0], 95), 38.5)

    def test_parse_qtypes(self) -> None:
        self.assertEqual([label for label, _ in dnsgauge.parse_qtypes("a,https")], ["A", "HTTPS"])
        with self.assertRaises(ValueError):
            dnsgauge.parse_qtypes("A,NOTATYPE")

    def test_progress_eta_includes_pace(self) -> None:
        err = io.StringIO()
        with mock.patch.object(dnsgauge, "udp_query", return_value=make_measurement(latency_ms=100.0)), mock.patch("time.sleep"), mock.patch("sys.stderr", err):
            dnsgauge.run_measurements(
                [dnsgauge.ResolverProfile("r", "P", "UDP", "1.1.1.1")],
                [dnsgauge.WorkloadEntry("example.com", [("A", 1)] * 2, "positive", "public")],
                passes=1, timeout=1.0, edns_payload=1232, pace_ms=900, seed=1, bootstrap_mode="skip", show_progress=True,
            )
        self.assertIn("ETA 01s", err.getvalue())  # (100 + 900)ms * 1 remaining
        self.assertTrue(err.getvalue().endswith("\n"))


class ArgsTests(unittest.TestCase):
    def test_default_subcommand_insertion(self) -> None:
        self.assertEqual(dnsgauge.parse_args([]).command, "recommend")
        args = dnsgauge.parse_args(["--format", "json"])
        self.assertEqual((args.command, args.format), ("recommend", "json"))
        self.assertEqual(dnsgauge.parse_args(["bench"]).command, "bench")
        self.assertFalse(dnsgauge.parse_args(["--no-current"]).include_current)

    def test_bad_values_exit(self) -> None:
        bad = [
            ["--udp", "not-an-ip"],
            ["--doh", "http://insecure.example/dns"],
            ["--doh", "https://"],
            ["--passes", "0"],
            ["--domains", "-1"],
            ["--timeout", "0"],
            ["--pace-ms", "-1"],
            ["--edns-payload", "100"],
            ["--qtypes", "A,BOGUS"],
            ["--workload", "file"],
        ]
        for argv in bad:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    dnsgauge.parse_args(argv)

    def test_protocols(self) -> None:
        self.assertEqual(dnsgauge.parse_args([]).protocols, list(dnsgauge.PROTOCOLS))
        self.assertEqual(dnsgauge.parse_args(["--protocols", "DOT, doq"]).protocols, ["DoT", "DoQ"])
        for bad in ["dns", "", "udp,tcp"]:
            with self.subTest(bad=bad), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                dnsgauge.parse_args(["--protocols", bad])

    def test_good_values(self) -> None:
        args = dnsgauge.parse_args(["--udp", "192.0.2.1", "--doh", "https://x.example/dns-query", "--pace-ms", "0", "--workload", "file", "--domains-file", "f"])
        self.assertEqual((args.udp, args.doh, args.pace_ms), (["192.0.2.1"], ["https://x.example/dns-query"], 0))


class ResolverSelectionTests(unittest.TestCase):
    def test_build_resolvers_dedupe_current(self) -> None:
        state = dnsgauge.SystemState("linux", resolvers=[dnsgauge.SystemResolver("1.1.1.1", "ipv4")])
        resolvers = dnsgauge.build_resolvers(state, True, [], [], "auto")
        matching = [r for r in resolvers if r.endpoint == "1.1.1.1"]
        self.assertEqual(len(matching), 1)
        self.assertTrue(matching[0].is_current)

    def test_build_resolvers_ipv4_filter(self) -> None:
        state = dnsgauge.SystemState("linux", resolvers=[dnsgauge.SystemResolver("2001:db8::1", "ipv6")])
        resolvers = dnsgauge.build_resolvers(state, True, ["2001:db8::2"], [], "ipv4")
        self.assertTrue(all(r.family != "ipv6" for r in resolvers))

    def test_choose_baseline_ids(self) -> None:
        state = dnsgauge.SystemState("linux", resolvers=[dnsgauge.SystemResolver("192.0.2.9", "ipv4")])
        resolvers = dnsgauge.build_resolvers(state, True, [], [], "auto")
        self.assertEqual(dnsgauge.choose_baseline_ids([], resolvers), ["current-1", "cloudflare-udp-v4", "google-udp-v4"])
        self.assertEqual(dnsgauge.choose_baseline_ids(["google-udp-v4", "GOOGLE-UDP-V4", "google-udp-v4"], resolvers), ["google-udp-v4"])
        self.assertEqual(dnsgauge.choose_baseline_ids(["nope"], resolvers), [])

    def test_same_url_kept_for_doh_and_doh3_and_protocol_filter(self) -> None:
        state = dnsgauge.SystemState("linux")
        resolvers = dnsgauge.build_resolvers(state, False, [], [], "auto")
        url = "https://cloudflare-dns.com/dns-query"
        self.assertEqual(sorted(r.protocol for r in resolvers if r.endpoint == url), ["DoH", "DoH3"])
        only = dnsgauge.build_resolvers(state, False, ["192.0.2.1"], [], "auto", ["DoT", "DoQ"])
        self.assertEqual({r.protocol for r in only}, {"DoT", "DoQ"})

    def test_provider_baseline_still_means_udp_or_doh(self) -> None:
        resolvers = dnsgauge.build_resolvers(dnsgauge.SystemState("linux"), False, [], [], "auto")
        self.assertEqual(dnsgauge.choose_baseline_ids(["cloudflare"], resolvers), ["cloudflare-doh"])

    def test_family_mode_pins_session_protocols(self) -> None:
        dot = dnsgauge.ResolverProfile("x-dot", "X", "DoT", "tls://dns.example")
        doh = dnsgauge.ResolverProfile("x-doh", "X", "DoH", "https://dns.example/dns-query")
        out = dnsgauge.apply_bootstrap_measurements([dot, doh], "skip", "ipv4")
        self.assertEqual([p.family for p in out], ["ipv4", "auto"])

    def test_baselines_fall_back_when_udp_excluded(self) -> None:
        resolvers = dnsgauge.build_resolvers(dnsgauge.SystemState("linux"), False, [], [], "auto", ["DoT"])
        self.assertEqual(dnsgauge.choose_baseline_ids([], resolvers), ["cloudflare-dot", "google-dot"])
        self.assertEqual(dnsgauge.choose_baseline_ids(["nope"], resolvers), [])

    def test_switch_steps_name_dot_host(self) -> None:
        steps = dnsgauge.manual_switch_steps(dnsgauge.ResolverProfile("q", "Quad9", "DoT", "tls://dns.quad9.net"), "macos")
        self.assertIn("`dns.quad9.net`", steps[0])

    def test_results_table_shows_endpoint_for_current_and_custom(self) -> None:
        def result(profile):
            m = dnsgauge.aggregate_metrics([make_measurement()])
            return dnsgauge.ResolverResult(profile, m, m, m, 1.0, [], [])

        table = dnsgauge.results_table(
            [
                result(dnsgauge.ResolverProfile("c", "Current Resolver", "UDP", "127.0.0.1", is_current=True, source="system")),
                result(dnsgauge.ResolverProfile("x", "Custom", "UDP", "192.0.2.1", source="custom")),
                result(dnsgauge.ResolverProfile("d", "Cloudflare", "UDP", "1.1.1.1")),
            ]
        )
        self.assertIn("Current Resolver (current) 127.0.0.1", table)
        self.assertIn("Custom 192.0.2.1", table)
        self.assertNotIn("Cloudflare 1.1.1.1", table)


class CorrectnessTableTests(unittest.TestCase):
    def test_cases(self) -> None:
        cases = [
            ("transport_error", dict(transport_ok=False, semantic_kind="timeout"), dict(expectation="positive", semantic_kind="ok", answer_count=1), "transport_error"),
            ("nxdomain match", dict(expectation="nxdomain", semantic_kind="nxdomain"), dict(expectation="nxdomain", semantic_kind="nxdomain"), "match"),
            ("servfail vs nxdomain", dict(expectation="nxdomain", semantic_kind="servfail"), dict(expectation="nxdomain", semantic_kind="nxdomain"), "mismatch"),
            ("empty answer", dict(semantic_kind="ok", answer_count=0), dict(semantic_kind="ok", answer_count=2, answer_fingerprint="A:1.1.1.1"), "empty_answer"),
            ("https content mismatch", dict(qtype="HTTPS", semantic_kind="ok", answer_count=1, answer_fingerprint="HTTPS:other"), dict(qtype="HTTPS", semantic_kind="ok", answer_count=1, answer_fingerprint="HTTPS:base"), "content_mismatch"),
            ("positive match", dict(semantic_kind="ok", answer_count=1, answer_fingerprint="A:9.9.9.9"), dict(semantic_kind="ok", answer_count=1, answer_fingerprint="A:1.1.1.1"), "match"),
        ]
        for name, candidate_kw, baseline_kw, expected in cases:
            with self.subTest(name):
                candidate = make_measurement("cand", **candidate_kw)
                baseline = make_measurement("base", **baseline_kw)
                dnsgauge.apply_correctness_validation([candidate, baseline], ["base"])
                self.assertEqual(candidate.correctness, expected)


def fake_result(resolver_id: str, score: float, correctness: float) -> "dnsgauge.ResolverResult":
    m = dnsgauge.aggregate_metrics([make_measurement()])
    m.correctness_pct = correctness
    return dnsgauge.ResolverResult(dnsgauge.ResolverProfile(resolver_id, "P", "UDP", "1.1.1.1", "ipv4"), m, m, m, score, [], [])


class RecommendTests(unittest.TestCase):
    def test_confidence(self) -> None:
        empty = dnsgauge.recommend_resolver([], "linux")
        self.assertEqual((empty.winner, empty.confidence), (None, "low"))
        cases = [
            ("low correctness", [fake_result("a", 90, 94.9), fake_result("b", 50, 99)], "low"),
            ("gap 8", [fake_result("a", 90, 99), fake_result("b", 82, 99)], "high"),
            ("gap 7.9", [fake_result("a", 90, 99), fake_result("b", 82.1, 99)], "medium"),
        ]
        for name, results, expected in cases:
            with self.subTest(name):
                self.assertEqual(dnsgauge.recommend_resolver(results, "linux").confidence, expected)


class MainTests(unittest.TestCase):
    def run_main(self, argv):
        state = dnsgauge.SystemState("linux", resolvers=[dnsgauge.SystemResolver("192.0.2.9", "ipv4")])
        workload = ([dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "public")], {"requested_mode": "public", "selected_source": "public", "positive_domains": 1, "nxdomain_cases": 0})
        measurements = [
            make_measurement("cloudflare-udp-v4", answer_count=1, answer_fingerprint="A:1"),
            make_measurement("google-udp-v4", answer_count=1, answer_fingerprint="A:1"),
        ]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(dnsgauge, "discover_system_state", return_value=state), mock.patch.object(
            dnsgauge, "build_workload", return_value=workload
        ), mock.patch.object(dnsgauge, "apply_bootstrap_measurements", side_effect=lambda r, *a: r), mock.patch.object(
            dnsgauge, "run_measurements", return_value=measurements
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = dnsgauge.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_recommend_json(self) -> None:
        rc, out, _ = self.run_main(["recommend", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        for key in ["schema_version", "command", "version", "system_state", "workload", "baselines", "results", "measurements", "recommendation"]:
            self.assertIn(key, payload)
        self.assertEqual(payload["command"], "recommend")

    def test_bench_json_has_no_recommendation(self) -> None:
        rc, out, _ = self.run_main(["bench", "--format", "json"])
        self.assertEqual(rc, 0)
        self.assertNotIn("recommendation", json.loads(out))

    def test_missing_domains_file_returns_2(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = dnsgauge.main(["bench", "--domains-file", "/nonexistent/dnsgauge-domains.txt", "--format", "json"])
        self.assertEqual(rc, 2)
        self.assertIn("dnsgauge: error:", err.getvalue())

    def test_keyboard_interrupt_returns_130(self) -> None:
        err = io.StringIO()
        with mock.patch.object(dnsgauge, "run_bench_or_recommend", side_effect=KeyboardInterrupt), contextlib.redirect_stderr(err):
            rc = dnsgauge.main(["bench"])
        self.assertEqual(rc, 130)
        self.assertIn("Interrupted.", err.getvalue())

    def test_browser_privacy_notice(self) -> None:
        state = dnsgauge.SystemState("linux")
        entries = [dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "browser")]
        meta = {"requested_mode": "browser", "selected_source": "browser", "positive_domains": 4, "nxdomain_cases": 1}
        for fmt in ["table", "json"]:
            err = io.StringIO()
            with self.subTest(fmt=fmt), mock.patch.object(dnsgauge, "discover_system_state", return_value=state), mock.patch.object(
                dnsgauge, "build_workload", return_value=(entries, meta)
            ), mock.patch.object(dnsgauge, "run_measurements", return_value=[make_measurement("cloudflare-udp-v4")]), mock.patch.object(
                dnsgauge, "apply_bootstrap_measurements", side_effect=lambda r, *a: r
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                dnsgauge.main(["bench", "--format", fmt])
            self.assertEqual(
                err.getvalue().strip().splitlines()[0],
                "Note: using 4 hostnames from local browser history; each is sent to every tested resolver. Use --workload public to avoid this.",
            )


class QuicAvailabilityTests(unittest.TestCase):
    def test_quic_protocols_skipped_with_note_when_aioquic_missing(self) -> None:
        seen = {}

        def fake_build(*args):
            seen["protocols"] = args[-1]
            return []

        err = io.StringIO()
        with mock.patch.object(dnsgauge.dns.quic, "have_quic", False), mock.patch.object(dnsgauge, "discover_system_state", return_value=dnsgauge.SystemState("linux")), mock.patch.object(
            dnsgauge, "build_resolvers", side_effect=fake_build
        ), mock.patch("sys.stderr", err):
            rc = dnsgauge.main(["bench", "--workload", "public", "--protocols", "dot,doh3,doq"])
        self.assertEqual(rc, 1)  # fake_build returns no resolvers
        self.assertEqual(seen["protocols"], ["DoT"])
        self.assertIn("skipping DoH3 and DoQ", err.getvalue())


class VersionTests(unittest.TestCase):
    def test_cli_version_matches_pyproject(self) -> None:
        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject.read_text(), re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(dnsgauge.VERSION, match.group(1))


if __name__ == "__main__":
    unittest.main()
