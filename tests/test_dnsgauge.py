import contextlib
import io
import json
import re
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import dns.flags
import dns.message
import dns.quic
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import dnsgauge  # noqa: E402

REAL_HAS_IPV6_ROUTE = dnsgauge.workload.has_ipv6_route


def setUpModule() -> None:
    # Resolver selection must not depend on the test machine's network.
    patcher = mock.patch.object(dnsgauge.workload, "has_ipv6_route", return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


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
            with mock.patch.object(dnsgauge.workload, "load_browser_domains", return_value=["browser.example"]):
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


class ScoreRankingTests(unittest.TestCase):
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
            dnsgauge.cli,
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
        scoped_only = SCUTIL_SAMPLE[SCUTIL_SAMPLE.index("DNS configuration (for scoped queries)") :]
        state = dnsgauge.parse_scutil_dns(scoped_only)
        self.assertEqual(
            [(r.nameserver, r.interface) for r in state.resolvers], [("192.0.2.53", "en0"), ("198.51.100.1", "en1")]
        )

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
        with mock.patch.object(
            dnsgauge.workload, "load_browser_domains", return_value=["a..com", "good.example", "1.2.3.4"]
        ):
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
        self.assertEqual(
            (m.pass_label, m.bootstrap_ms, m.endpoint, m.expectation), ("warm", 7.0, "192.0.2.1", "positive")
        )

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
        with (
            mock.patch("dns.query.udp", return_value=self._truncated()),
            mock.patch("dns.query.tcp", return_value=tcp_resp),
            mock.patch("time.perf_counter", side_effect=[0.0, 1.0, 3.0]),
        ):
            m = self.udp()
        self.assertTrue(m.tcp_fallback and m.transport_ok and m.trunc)
        self.assertAlmostEqual(m.latency_ms, 3000.0)

    def test_tcp_fallback_failure(self) -> None:
        with (
            mock.patch("dns.query.udp", return_value=self._truncated()),
            mock.patch("dns.query.tcp", side_effect=OSError()),
            mock.patch("time.perf_counter", side_effect=[0.0, 1.0, 5.0]),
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
        with (
            mock.patch.object(dnsgauge.transports, "open_session", return_value=sock) as opener,
            mock.patch("dns.query.tls", return_value=self.response()) as tls,
        ):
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
        with (
            mock.patch.object(dnsgauge.transports, "open_session", return_value=fresh),
            mock.patch("dns.query.tls", side_effect=[EOFError(), self.response()]),
        ):
            m = self.run_query(self.dot, sessions)
        self.assertTrue(m.transport_ok)
        stale.close.assert_called_once()
        self.assertIs(sessions["x-dot"], fresh)

    def test_fresh_session_failure_is_not_retried(self) -> None:
        sessions = {}
        with mock.patch.object(dnsgauge.transports, "open_session", side_effect=OSError("refused")) as opener:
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
        with (
            mock.patch("dns.query.https", side_effect=error) as https,
            mock.patch.object(dnsgauge.transports, "open_session") as opener,
        ):
            m = self.run_query(self.doh3, sessions)
        https.assert_called_once()
        opener.assert_not_called()
        self.assertEqual((m.semantic_kind, m.transport_ok), ("http_err", False))

    def test_open_session_honours_family_and_falls_back(self) -> None:
        profile = dnsgauge.ResolverProfile("x-doq", "X", "DoQ", "quic://dns.example", family="ipv4")
        infos = [(2, 1, 6, "", ("192.0.2.1", 853)), (2, 1, 6, "", ("192.0.2.2", 853))]
        manager = mock.Mock()
        conn = mock.Mock()
        manager.connect.return_value = conn
        with (
            mock.patch("socket.getaddrinfo", return_value=infos) as gai,
            mock.patch("dns.quic.SyncQuicManager", return_value=manager, create=True),
        ):
            session = dnsgauge.open_session(profile, 1.0)
        self.assertEqual(gai.call_args.args[2], socket.AF_INET)
        self.assertEqual(session, (conn, "192.0.2.1"))

    def test_open_session_bounds_quic_handshakes_when_all_addresses_dead(self) -> None:
        profile = dnsgauge.ResolverProfile("x-doq", "X", "DoQ", "quic://dns.example")
        hosts = ("192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2")
        infos = [(2, 2, 17, "", (host, 853)) for host in hosts]
        dead = mock.Mock()
        dead.make_stream.side_effect = dns.exception.Timeout
        manager = mock.Mock()
        manager.connect.return_value = dead
        with (
            mock.patch("socket.getaddrinfo", return_value=infos),
            mock.patch("dns.quic.SyncQuicManager", return_value=manager, create=True),
        ):
            with self.assertRaises(dns.exception.Timeout):
                dnsgauge.open_session(profile, 2.0)
        self.assertEqual([c.args[0] for c in manager.connect.call_args_list], ["192.0.2.1", "2001:db8::1"])
        self.assertEqual([c.args[0] for c in dead.make_stream.call_args_list], [1.0, 1.0])

    def test_open_session_falls_back_when_quic_handshake_fails(self) -> None:
        profile = dnsgauge.ResolverProfile("x-doq", "X", "DoQ", "quic://dns.example")
        infos = [(2, 2, 17, "", ("192.0.2.1", 853)), (30, 2, 17, "", ("2001:db8::1", 853, 0, 0))]
        dead, live = mock.Mock(), mock.Mock()
        dead.make_stream.side_effect = dns.exception.Timeout
        manager = mock.Mock()
        manager.connect.side_effect = [dead, live]
        with (
            mock.patch("socket.getaddrinfo", return_value=infos) as gai,
            mock.patch("dns.quic.SyncQuicManager", return_value=manager, create=True),
        ):
            session = dnsgauge.open_session(profile, 1.0)
        self.assertEqual(session, (live, "2001:db8::1"))
        dead.close.assert_called_once()
        self.assertEqual(gai.call_args.args[3], socket.SOCK_DGRAM)

    def test_close_session_closes_quic_connection(self) -> None:
        conn = mock.Mock()
        dnsgauge.close_session((conn, "192.0.2.1"))
        conn.close.assert_called_once()

    def test_run_measurements_closes_sessions(self) -> None:
        sock = mock.Mock()
        sock.getpeername.return_value = ("192.0.2.1", 853)
        with (
            mock.patch.object(dnsgauge.transports, "open_session", return_value=sock),
            mock.patch("dns.query.tls", return_value=self.response()),
            mock.patch("time.sleep"),
        ):
            measurements = dnsgauge.run_measurements(
                [self.dot],
                [self.entry],
                passes=2,
                timeout=1.0,
                edns_payload=1232,
                pace_ms=0,
                seed=1,
                show_progress=False,
            )
        self.assertEqual([m.protocol for m in measurements], ["DoT", "DoT"])
        sock.close.assert_called_once()


class RunnerTests(unittest.TestCase):
    udp = [dnsgauge.ResolverProfile(name, "P", "UDP", "192.0.2.1") for name in ("a", "b", "c")]
    workload = [
        dnsgauge.WorkloadEntry(f"d{i}.example", [("A", 1), ("AAAA", 28)], "positive", "public") for i in range(4)
    ]

    def run_udp(self, resolvers=None, ok=lambda profile, entry: True, **kwargs):
        def query(profile, entry, label, value, timeout, edns, pass_index):
            good = ok(profile, entry)
            return make_measurement(
                profile.resolver_id,
                domain=entry.domain,
                qtype=label,
                pass_index=pass_index,
                transport_ok=good,
                semantic_kind="ok" if good else "timeout",
                latency_ms=10.0 if good else None,
            )

        args = dict(passes=2, timeout=1.0, edns_payload=1232, pace_ms=0, seed=7, show_progress=False)
        args.update(kwargs)
        with mock.patch.object(dnsgauge.runner, "udp_query", side_effect=query):
            return dnsgauge.run_measurements(resolvers or self.udp, self.workload, **args)

    @staticmethod
    def keys(measurements):
        return [(m.resolver_id, m.pass_index, m.domain, m.qtype) for m in measurements]

    def test_seed_gives_each_resolver_its_own_reproducible_order(self) -> None:
        first = self.keys(self.run_udp())
        self.assertEqual(first, self.keys(self.run_udp()))
        orders = {name: [k[1:] for k in first if k[0] == name] for name in "abc"}
        self.assertNotEqual(orders["a"], orders["b"])
        # an order depends on the resolver id alone, not on which other resolvers run
        self.assertEqual([k[1:] for k in self.keys(self.run_udp([self.udp[1]]))], orders["b"])
        for order in orders.values():
            self.assertEqual([k[0] for k in order], [1] * 8 + [2] * 8)
            self.assertNotEqual([k[1:] for k in order[:8]], [k[1:] for k in order[8:]])

    def test_worker_count_does_not_change_results_or_their_order(self) -> None:
        self.assertEqual(self.keys(self.run_udp(workers=1)), self.keys(self.run_udp(workers=4)))

    def test_resolvers_run_in_parallel(self) -> None:
        barrier = threading.Barrier(3, timeout=5)

        def ok(profile, entry):
            barrier.wait()  # raises unless all three resolvers are in flight at once
            return True

        self.assertEqual(len(self.run_udp(ok=ok, workers=3)), 48)

    def test_breaker_skips_the_rest(self) -> None:
        stats = {}
        calls = []

        def ok(profile, entry):
            calls.append(profile.resolver_id)
            return profile.resolver_id != "a"

        measurements = self.run_udp(ok=ok, max_consecutive_failures=3, stats=stats, dnssec_check=False)
        self.assertEqual((calls.count("a"), calls.count("b")), (3, 16))
        rows = [m for m in measurements if m.resolver_id == "a"]
        self.assertEqual([m.semantic_kind for m in rows], ["timeout"] * 3 + ["skipped"] * 13)
        self.assertTrue(all(not m.transport_ok and m.latency_ms is None for m in rows))
        self.assertEqual([m.pass_label for m in rows].count("warm"), 8)
        dnsgauge.apply_correctness_validation(measurements, ["b"])
        results = {r.profile.resolver_id: r for r in dnsgauge.build_results(self.udp, measurements, stats)}
        self.assertEqual(results["a"].overall.n, results["b"].overall.n)
        self.assertEqual(results["a"].caveats[0], "stopped after 3 consecutive failures")
        payload = {row["resolver"]["resolver_id"]: row for row in dnsgauge.bench_rows(list(results.values()))}
        self.assertEqual((payload["a"]["circuit_open"], payload["b"]["circuit_open"]), (True, False))

    def test_breaker_needs_consecutive_failures_and_can_be_disabled(self) -> None:
        count = iter(range(1000))
        alternating = self.run_udp([self.udp[0]], ok=lambda p, e: next(count) % 2 == 0, max_consecutive_failures=2)
        self.assertNotIn("skipped", [m.semantic_kind for m in alternating])
        down = self.run_udp([self.udp[0]], ok=lambda p, e: False, max_consecutive_failures=0)
        self.assertEqual([m.semantic_kind for m in down], ["timeout"] * 16)

    def test_priming_query_fills_setup_ms_and_is_not_measured(self) -> None:
        profiles = [
            dnsgauge.ResolverProfile(f"x-{p.lower()}", "X", p, "https://dns.example/dns-query", bootstrap_ms=500.0)
            for p in dnsgauge.ENCRYPTED_PROTOCOLS
        ]
        seen = []

        def query(profile, entry, label, *args, **kwargs):
            seen.append((profile.resolver_id, entry.domain, label))
            priming = entry.domain == "."
            return make_measurement(profile.resolver_id, domain=entry.domain, latency_ms=99.0 if priming else 10.0)

        stats = {}
        with (
            mock.patch.object(dnsgauge.runner, "doh_query", side_effect=query),
            mock.patch.object(dnsgauge.runner, "session_query", side_effect=query),
        ):
            measurements = dnsgauge.run_measurements(
                profiles, self.workload, 1, 1.0, 1232, 0, 1, False, stats=stats, dnssec_check=False
            )
        for profile in profiles:
            own = [s for s in seen if s[0] == profile.resolver_id]
            self.assertEqual(own[0][1:], (".", "NS"))
            self.assertEqual(len(own), 9)
        self.assertEqual({m.latency_ms for m in measurements}, {10.0})  # no setup or bootstrap time added
        self.assertEqual(len(measurements), 32)
        rows = dnsgauge.bench_rows(dnsgauge.build_results(profiles, measurements, stats))
        self.assertEqual({(r["setup_ms"], r["bootstrap_ms"]) for r in rows}, {(99.0, 500.0)})

    def test_failed_priming_is_not_a_measurement(self) -> None:
        stats = {}
        profile = dnsgauge.ResolverProfile("x-dot", "X", "DoT", "tls://dns.example")
        with mock.patch.object(dnsgauge.transports, "open_session", side_effect=OSError("down")):
            measurements = dnsgauge.run_measurements(
                [profile], self.workload[:1], 1, 1.0, 1232, 0, 1, False, max_consecutive_failures=2, stats=stats
            )
        self.assertEqual([m.semantic_kind for m in measurements], ["other", "other"])
        self.assertIsNone(stats["x-dot"].setup_ms)

    def test_reconnect_time_is_excluded_and_counted(self) -> None:
        profile = dnsgauge.ResolverProfile("x-dot", "X", "DoT", "tls://dns.example")
        clock = [0.0]
        response = dns.message.make_response(dns.message.make_query("example.com", "A"))

        def spend(seconds, result):
            clock[0] += seconds
            if isinstance(result, Exception):
                raise result
            return result

        sock = mock.Mock()
        sock.getpeername.return_value = ("192.0.2.1", 853)
        # priming, then a query on a connection the server dropped, its retry, and one more
        replies = iter([(0.02, response), (0.7, EOFError()), (0.03, response), (0.04, response)])
        stats = {}
        with (
            mock.patch("time.perf_counter", side_effect=lambda: clock[0]),
            mock.patch.object(dnsgauge.transports, "open_session", side_effect=lambda *a: spend(0.5, sock)),
            mock.patch("dns.query.tls", side_effect=lambda *a, **k: spend(*next(replies))),
        ):
            measurements = dnsgauge.run_measurements(
                [profile], self.workload[:1], 1, 1.0, 1232, 0, 1, False, stats=stats
            )
        self.assertAlmostEqual(stats["x-dot"].setup_ms, 520.0)  # handshake included
        self.assertEqual([round(m.latency_ms) for m in measurements], [30, 40])
        self.assertEqual([m.reconnected for m in measurements], [True, False])
        self.assertEqual(stats["x-dot"].reconnects, 1)
        results = dnsgauge.build_results([profile], measurements, stats)
        self.assertEqual(dnsgauge.bench_rows(results)[0]["reconnects"], 1)

    def test_eta_accounts_for_workers(self) -> None:
        err = io.StringIO()
        with mock.patch("sys.stderr", err), mock.patch("time.sleep"):
            self.run_udp(self.udp[:2], passes=1, pace_ms=990, workers=2, show_progress=True)
        self.assertIn("Progress 1/16 (6%) | avg 10ms | ETA 07s", err.getvalue())  # 1s * 15 left / 2

    def test_runner_flags(self) -> None:
        args = dnsgauge.parse_args([])
        self.assertEqual((args.workers, args.max_consecutive_failures), (4, 5))
        args = dnsgauge.parse_args(["--workers", "1", "--max-consecutive-failures", "0"])
        self.assertEqual((args.workers, args.max_consecutive_failures), (1, 0))
        for argv in (["--workers", "0"], ["--workers", "x"], ["--max-consecutive-failures", "-1"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                dnsgauge.parse_args(argv)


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
        with (
            mock.patch.object(dnsgauge.runner, "udp_query", return_value=make_measurement(latency_ms=100.0)),
            mock.patch("time.sleep"),
            mock.patch("sys.stderr", err),
        ):
            dnsgauge.run_measurements(
                [dnsgauge.ResolverProfile("r", "P", "UDP", "1.1.1.1")],
                [dnsgauge.WorkloadEntry("example.com", [("A", 1)] * 2, "positive", "public")],
                passes=1,
                timeout=1.0,
                edns_payload=1232,
                pace_ms=900,
                seed=1,
                show_progress=True,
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
        args = dnsgauge.parse_args(
            [
                "--udp",
                "192.0.2.1",
                "--doh",
                "https://x.example/dns-query",
                "--pace-ms",
                "0",
                "--workload",
                "file",
                "--domains-file",
                "f",
            ]
        )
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
        self.assertEqual(
            dnsgauge.choose_baseline_ids([], resolvers), ["current-1", "cloudflare-udp-v4", "google-udp-v4"]
        )
        self.assertEqual(
            dnsgauge.choose_baseline_ids(["google-udp-v4", "GOOGLE-UDP-V4", "google-udp-v4"], resolvers),
            ["google-udp-v4"],
        )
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
        steps = dnsgauge.manual_switch_steps(
            dnsgauge.ResolverProfile("q", "Quad9", "DoT", "tls://dns.quad9.net"), "macos"
        )
        self.assertIn("`dns.quad9.net`", steps[0])

    def test_results_table_shows_endpoint_for_current_and_custom(self) -> None:
        def result(profile):
            m = dnsgauge.aggregate_metrics([make_measurement()])
            return dnsgauge.ResolverResult(profile, m, m, m, 1.0, [], [])

        table = dnsgauge.results_table(
            [
                result(
                    dnsgauge.ResolverProfile(
                        "c", "Current Resolver", "UDP", "127.0.0.1", is_current=True, source="system"
                    )
                ),
                result(dnsgauge.ResolverProfile("x", "Custom", "UDP", "192.0.2.1", source="custom")),
                result(dnsgauge.ResolverProfile("d", "Cloudflare", "UDP", "1.1.1.1")),
            ]
        )
        self.assertIn("Current Resolver (current) 127.0.0.1", table)
        self.assertIn("Custom 192.0.2.1", table)
        self.assertNotIn("Cloudflare 1.1.1.1", table)


HARDWARE_PORTS = """Hardware Port: Thunderbolt Bridge
Device: bridge0

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb

Hardware Port: USB 10/100 LAN
Device: en5
"""


class CustomEndpointTests(unittest.TestCase):
    def test_normalized_args(self) -> None:
        args = dnsgauge.parse_args(
            [
                "--dot",
                "dns.example",
                "--dot",
                "tls://a.example:8853",
                "--doq",
                "q.example:853",
                "--doq",
                "quic://r.example",
                "--doh3",
                "https://h.example/dns-query",
            ]
        )
        self.assertEqual(args.dot, ["tls://dns.example", "tls://a.example:8853"])
        self.assertEqual(args.doq, ["quic://q.example:853", "quic://r.example"])
        self.assertEqual(args.doh3, ["https://h.example/dns-query"])

    def test_bad_endpoints_exit(self) -> None:
        bad = [
            ["--dot", "quic://x.example"],
            ["--dot", "x.example:99999"],
            ["--dot", "tls://"],
            ["--doq", "tls://x.example"],
            ["--doq", "x.example/path"],
            ["--doh3", "http://x.example/dns"],
        ]
        for argv in bad:
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                dnsgauge.parse_args(argv)

    def test_build_resolvers_adds_custom(self) -> None:
        resolvers = dnsgauge.build_resolvers(
            dnsgauge.SystemState("linux"),
            False,
            [],
            [],
            "auto",
            dnsgauge.PROTOCOLS,
            ["tls://d.example"],
            ["https://h.example/q"],
            ["quic://q.example"],
        )
        custom = {r.resolver_id: r for r in resolvers if r.source == "custom"}
        self.assertEqual(set(custom), {"custom-dot-1", "custom-doh3-1", "custom-doq-1"})
        self.assertEqual(
            [(r.provider, r.protocol, r.endpoint) for r in custom.values()],
            [
                ("Custom", "DoT", "tls://d.example"),
                ("Custom", "DoH3", "https://h.example/q"),
                ("Custom", "DoQ", "quic://q.example"),
            ],
        )

    def test_quic_skip_drops_custom_quic(self) -> None:
        resolvers = dnsgauge.build_resolvers(
            dnsgauge.SystemState("linux"),
            False,
            [],
            [],
            "auto",
            ["DoT"],
            ["tls://d.example"],
            ["https://h.example/q"],
            ["quic://q.example"],
        )
        self.assertEqual([r.resolver_id for r in resolvers if r.source == "custom"], ["custom-dot-1"])


class ProvidersTests(unittest.TestCase):
    def test_arg(self) -> None:
        self.assertEqual(
            dnsgauge.parse_args(["--providers", "Cloudflare, QUAD9,current"]).providers,
            ["cloudflare", "quad9", "current"],
        )
        self.assertIsNone(dnsgauge.parse_args([]).providers)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
            dnsgauge.parse_args(["--providers", "cloudflare,nope"])
        self.assertIn("cloudflare", err.getvalue())
        self.assertIn("custom", err.getvalue())

    def test_filter(self) -> None:
        state = dnsgauge.SystemState("linux", resolvers=[dnsgauge.SystemResolver("192.0.2.9", "ipv4")])
        resolvers = dnsgauge.build_resolvers(state, True, ["192.0.2.1"], [], "auto")
        kept = dnsgauge.filter_providers(resolvers, ["quad9", "current", "custom"])
        self.assertEqual({r.provider for r in kept}, {"Quad9", "Current Resolver", "Custom"})
        self.assertEqual({r.provider for r in dnsgauge.filter_providers(resolvers, ["cloudflare"])}, {"Cloudflare"})
        self.assertEqual(dnsgauge.filter_providers(resolvers, None), resolvers)


class SwitchStepsTests(unittest.TestCase):
    def steps(self, os_name, iface, ip="1.1.1.1", ports=HARDWARE_PORTS):
        profile = dnsgauge.ResolverProfile("x", "Cloudflare", "UDP", ip)
        with mock.patch.object(dnsgauge.render, "run_command", return_value=ports) as run:
            return "\n".join(dnsgauge.manual_switch_steps(profile, os_name, iface)), run

    def test_macos_maps_device_to_service(self) -> None:
        text, run = self.steps("macos", "en5")
        run.assert_called_once_with(["networksetup", "-listallhardwareports"])
        self.assertIn('networksetup -setdnsservers "USB 10/100 LAN" 1.1.1.1', text)

    def test_macos_fallback(self) -> None:
        for iface, ports in [("en9", HARDWARE_PORTS), ("", HARDWARE_PORTS), ("en0", "")]:
            with self.subTest(iface=iface):
                text, _ = self.steps("macos", iface, ports=ports)
                self.assertIn('networksetup -setdnsservers "Wi-Fi" 1.1.1.1', text)

    def test_linux_and_windows(self) -> None:
        text, run = self.steps("linux", "eth0", "2606:4700:4700::1111")
        run.assert_not_called()
        self.assertIn("resolvectl dns eth0 2606:4700:4700::1111", text)
        self.assertIn("ipv6.dns 2606:4700:4700::1111", text)
        text, _ = self.steps("windows", "Ethernet 2")
        self.assertIn('Set-DnsClientServerAddress -InterfaceAlias "Ethernet 2" -ServerAddresses 1.1.1.1', text)

    def test_encrypted_guidance_unchanged_and_names_host(self) -> None:
        profile = dnsgauge.ResolverProfile("q", "Quad9", "DoQ", "quic://dns.quad9.net")
        self.assertIn("`dns.quad9.net`", dnsgauge.manual_switch_steps(profile, "linux", "eth0")[0])


class CorrectnessTableTests(unittest.TestCase):
    def test_cases(self) -> None:
        cases = [
            (
                "transport_error",
                dict(transport_ok=False, semantic_kind="timeout"),
                dict(expectation="positive", semantic_kind="ok", answer_count=1),
                "transport_error",
            ),
            (
                "nxdomain match",
                dict(expectation="nxdomain", semantic_kind="nxdomain"),
                dict(expectation="nxdomain", semantic_kind="nxdomain"),
                "match",
            ),
            (
                "servfail vs nxdomain",
                dict(expectation="nxdomain", semantic_kind="servfail"),
                dict(expectation="nxdomain", semantic_kind="nxdomain"),
                "mismatch",
            ),
            (
                "empty answer",
                dict(semantic_kind="ok", answer_count=0),
                dict(semantic_kind="ok", answer_count=2, answer_fingerprint="A:1.1.1.1"),
                "empty_answer",
            ),
            (
                "https content mismatch",
                dict(qtype="HTTPS", semantic_kind="ok", answer_count=1, answer_fingerprint="HTTPS:other"),
                dict(qtype="HTTPS", semantic_kind="ok", answer_count=1, answer_fingerprint="HTTPS:base"),
                "content_mismatch",
            ),
            (
                "positive match",
                dict(semantic_kind="ok", answer_count=1, answer_fingerprint="A:9.9.9.9"),
                dict(semantic_kind="ok", answer_count=1, answer_fingerprint="A:1.1.1.1"),
                "match",
            ),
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
    return dnsgauge.ResolverResult(
        dnsgauge.ResolverProfile(resolver_id, "P", "UDP", "1.1.1.1", "ipv4"), m, m, m, score, [], []
    )


class RecommendTests(unittest.TestCase):
    def test_confidence(self) -> None:
        empty = dnsgauge.recommend_resolver([], "linux")
        self.assertEqual((empty.winner, empty.confidence), (None, "low"))
        cases = [
            ("low correctness", [fake_result("a", 90, 94.9), fake_result("b", 50, 99)], "low"),
            ("gap 4", [fake_result("a", 90, 99), fake_result("b", 86, 99)], "high"),
            ("gap 3.9", [fake_result("a", 90, 99), fake_result("b", 86.1, 99)], "medium"),
        ]
        for name, results, expected in cases:
            with self.subTest(name):
                self.assertEqual(dnsgauge.recommend_resolver(results, "linux").confidence, expected)


class KeepCurrentTests(unittest.TestCase):
    def results(self, cur_score, cur_p95, cur_correct=100.0):
        win = fake_result("win", 90, 100)
        win.overall.p95_ms = 20.0
        cur = fake_result("cur", cur_score, cur_correct)
        cur.profile = dnsgauge.ResolverProfile(
            "cur", "Current Resolver", "UDP", "192.0.2.9", "ipv4", is_current=True, source="system"
        )
        cur.overall.p95_ms = cur_p95
        return [win, cur]

    def test_keep_when_close(self) -> None:
        rec = dnsgauge.recommend_resolver(self.results(87, 25), "linux")
        self.assertTrue(rec.keep_current)
        self.assertEqual(rec.winner.profile.resolver_id, "cur")
        self.assertIn("keep your current resolver", rec.reasons[0])

    def test_switch_when_not_close(self) -> None:
        for name, results in [
            ("score", self.results(86.9, 25)),
            ("p95", self.results(87, 25.1)),
            ("correct", self.results(87, 25, 98.9)),
        ]:
            with self.subTest(name):
                rec = dnsgauge.recommend_resolver(results, "linux")
                self.assertFalse(rec.keep_current)
                self.assertEqual(rec.winner.profile.resolver_id, "win")

    def test_output_has_no_switch_steps(self) -> None:
        results = self.results(87, 25)
        state = dnsgauge.SystemState("linux", active_interface="eth0")
        for fmt in ["table", "json"]:
            out = io.StringIO()
            with (
                self.subTest(fmt=fmt),
                mock.patch.object(dnsgauge.cli, "discover_system_state", return_value=state),
                mock.patch.object(
                    dnsgauge.cli,
                    "build_workload",
                    return_value=(
                        [],
                        {
                            "requested_mode": "public",
                            "selected_source": "public",
                            "positive_domains": 0,
                            "nxdomain_cases": 0,
                        },
                    ),
                ),
                mock.patch.object(dnsgauge.cli, "run_measurements", return_value=[]),
                mock.patch.object(dnsgauge.cli, "apply_bootstrap_measurements", side_effect=lambda r, *a: r),
                mock.patch.object(dnsgauge.cli, "build_results", return_value=results),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                dnsgauge.main(["recommend", "--format", fmt])
            if fmt == "json":
                rec = json.loads(out.getvalue())["recommendation"]
                self.assertEqual((rec["winner"], rec["keep_current"], rec["switch_steps"]), ("cur", True, []))
            else:
                self.assertIn("Keep current:", out.getvalue())
                self.assertNotIn("Switch Guidance", out.getvalue())


def scored_result(
    resolver_id: str, p50: float, p95: float, p99: float, jitter: float = 3.0
) -> "dnsgauge.ResolverResult":
    m = dnsgauge.aggregate_metrics([make_measurement()])
    m.transport_success_pct = m.semantic_success_pct = m.correctness_pct = 100.0
    m.suspicious_pct = m.empty_answer_pct = 0.0
    m.p50_ms, m.p95_ms, m.p99_ms, m.jitter_ms = p50, p95, p99, jitter
    profile = dnsgauge.ResolverProfile(resolver_id, "P", "UDP", "192.0.2.1", "ipv4")
    return dnsgauge.ResolverResult(profile, m, m, m, dnsgauge.compute_score(m), [], [])


class ScoringTests(unittest.TestCase):
    def test_perfect_resolver_scores_exactly_100(self) -> None:
        self.assertEqual(scored_result("a", 0.0, 0.0, 0.0, 0.0).score, 100.0)
        self.assertLessEqual(scored_result("b", 1.0, 2.0, 3.0, 0.5).score, 100.0)

    def test_three_times_faster_is_high_confidence(self) -> None:
        results = [scored_result("fast", 20, 40, 60), scored_result("slow", 60, 120, 180)]
        self.assertEqual(dnsgauge.recommend_resolver(results, "linux").confidence, "high")

    def test_near_equal_is_medium_confidence(self) -> None:
        results = [scored_result("a", 20, 40, 60), scored_result("b", 22, 44, 66)]
        self.assertEqual(dnsgauge.recommend_resolver(results, "linux").confidence, "medium")


class BootstrapTests(unittest.TestCase):
    def patch_resolver(self, resolve):
        patcher = mock.patch.object(dns.resolver, "Resolver")
        resolver = patcher.start()
        self.addCleanup(patcher.stop)
        resolver.return_value.resolve.side_effect = resolve
        return resolver.return_value.resolve

    def test_failed_a_lookup_still_queries_aaaa(self) -> None:
        def resolve(host, rdtype):
            if rdtype == "A":
                raise dns.resolver.NoAnswer()
            return ["2001:db8::1"]

        self.patch_resolver(resolve)
        profile = dnsgauge.ResolverProfile("x-dot", "X", "DoT", "tls://dns.example")
        self.assertEqual(dnsgauge.measure_doh_bootstrap(profile, "auto")[1], ("ipv6",))

    def test_ip_literal_skips_lookup(self) -> None:
        resolve = self.patch_resolver(AssertionError("no lookup expected"))
        for endpoint, family in (("https://192.0.2.1/dns-query", "ipv4"), ("tls://[2001:db8::1]", "ipv6")):
            with self.subTest(endpoint):
                profile = dnsgauge.ResolverProfile("x", "X", "DoH", endpoint)
                self.assertEqual(dnsgauge.measure_doh_bootstrap(profile, "auto"), (None, (family,)))
        resolve.assert_not_called()

    def test_shared_hostname_is_looked_up_once(self) -> None:
        resolve = self.patch_resolver(lambda host, rdtype: ["192.0.2.1"])
        profiles = [
            dnsgauge.ResolverProfile("x-doh", "X", "DoH", "https://dns.example/dns-query"),
            dnsgauge.ResolverProfile("x-dot", "X", "DoT", "tls://dns.example"),
        ]
        doh, dot = dnsgauge.apply_bootstrap_measurements(profiles, "separate", "auto")
        self.assertEqual(resolve.call_count, 2)  # one A, one AAAA
        self.assertEqual((doh.bootstrap_ms, doh.bootstrap_families), (dot.bootstrap_ms, dot.bootstrap_families))
        self.assertIsNotNone(dot.bootstrap_ms)

    def test_bootstrap_preserves_policy(self) -> None:
        with mock.patch.object(dnsgauge.transports, "measure_doh_bootstrap", return_value=(1.0, ("ipv4",))):
            out = dnsgauge.apply_bootstrap_measurements(list(dnsgauge.DEFAULT_RESOLVERS), "separate", "auto")
        self.assertEqual([p.policy for p in out], [p.policy for p in dnsgauge.DEFAULT_RESOLVERS])
        self.assertIn("adblock", {p.policy for p in out})

    def test_breaker_not_open_when_last_query_fails(self) -> None:
        profile = dnsgauge.ResolverProfile("x", "X", "UDP", "192.0.2.1")
        stats = {}

        def bad(p, entry, *a, **k):
            return make_measurement(p.resolver_id, domain=entry.domain, transport_ok=False, semantic_kind="timeout")

        workload = [dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "public")]
        with mock.patch.object(dnsgauge.runner, "udp_query", side_effect=bad):
            dnsgauge.run_measurements(
                [profile], workload, 1, 1.0, 1232, 0, 1, False, stats=stats, max_consecutive_failures=1
            )
        self.assertEqual(stats["x"].circuit_failures, 0)

    def test_dnssec_caveat_survives_cap(self) -> None:
        profile = dnsgauge.ResolverProfile("x", "X", "UDP", "192.0.2.1")
        ms = [make_measurement("x", transport_ok=False, semantic_kind="timeout")]
        result = dnsgauge.summarize_resolver(
            profile, ms, dnsgauge.ResolverStats(circuit_failures=5, dnssec_validating=False)
        )
        self.assertIn("does not validate DNSSEC", result.caveats)


class MainTests(unittest.TestCase):
    def run_main(self, argv):
        state = dnsgauge.SystemState("linux", resolvers=[dnsgauge.SystemResolver("192.0.2.9", "ipv4")])
        workload = (
            [dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "public")],
            {"requested_mode": "public", "selected_source": "public", "positive_domains": 1, "nxdomain_cases": 0},
        )
        measurements = [
            make_measurement("cloudflare-udp-v4", answer_count=1, answer_fingerprint="A:1"),
            make_measurement("google-udp-v4", answer_count=1, answer_fingerprint="A:1"),
        ]
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(dnsgauge.cli, "discover_system_state", return_value=state),
            mock.patch.object(dnsgauge.cli, "build_workload", return_value=workload),
            mock.patch.object(dnsgauge.cli, "apply_bootstrap_measurements", side_effect=lambda r, *a: r),
            mock.patch.object(dnsgauge.cli, "run_measurements", return_value=measurements),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = dnsgauge.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_recommend_json(self) -> None:
        rc, out, _ = self.run_main(["recommend", "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        for key in [
            "schema_version",
            "command",
            "version",
            "system_state",
            "workload",
            "baselines",
            "results",
            "measurements",
            "recommendation",
        ]:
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
        with (
            mock.patch.object(dnsgauge.cli, "run_bench_or_recommend", side_effect=KeyboardInterrupt),
            contextlib.redirect_stderr(err),
        ):
            rc = dnsgauge.main(["bench"])
        self.assertEqual(rc, 130)
        self.assertIn("Interrupted.", err.getvalue())

    def test_browser_privacy_notice(self) -> None:
        state = dnsgauge.SystemState("linux")
        entries = [dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "browser")]
        meta = {"requested_mode": "browser", "selected_source": "browser", "positive_domains": 4, "nxdomain_cases": 1}
        for fmt in ["table", "json"]:
            err = io.StringIO()
            with (
                self.subTest(fmt=fmt),
                mock.patch.object(dnsgauge.cli, "discover_system_state", return_value=state),
                mock.patch.object(dnsgauge.cli, "build_workload", return_value=(entries, meta)),
                mock.patch.object(
                    dnsgauge.cli, "run_measurements", return_value=[make_measurement("cloudflare-udp-v4")]
                ),
                mock.patch.object(dnsgauge.cli, "apply_bootstrap_measurements", side_effect=lambda r, *a: r),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err),
            ):
                dnsgauge.main(["bench", "--format", fmt])
            self.assertEqual(
                err.getvalue().strip().splitlines()[0],
                "Note: using 4 hostnames from local browser history; each is sent to every tested resolver. Use --workload public to avoid this.",
            )


class ReportOutputTests(MainTests):
    def test_table_has_p50_and_verbose_columns(self) -> None:
        m = dnsgauge.aggregate_metrics([make_measurement()])
        res = dnsgauge.ResolverResult(
            dnsgauge.ResolverProfile("c", "Cloudflare", "UDP", "1.1.1.1", policy="unfiltered"), m, m, m, 1.0, [], []
        )
        plain, verbose = dnsgauge.results_table([res]), dnsgauge.results_table([res], verbose=True)
        self.assertIn("p50", plain)
        self.assertNotIn("Jitter", plain)
        for col in ["Jitter", "Setup", "DNSSEC", "T/O", "Filt", "Policy"]:
            self.assertIn(col, verbose)
        self.assertIn("unfiltered", verbose)

    def test_output_writes_file_not_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            rc, out, err = self.run_main(["bench", "--format", "json", "--output", str(path)])
            self.assertEqual(rc, 0)
            self.assertEqual(out, "")
            self.assertIn(f"wrote {path}", err)
            self.assertEqual(json.loads(path.read_text())["schema_version"], 1)
            rc, out, err = self.run_main(["bench", "--output", str(path), "--quiet"])
            self.assertEqual((out, err), ("", ""))
            self.assertIn("Rank", path.read_text())

    def test_quiet_suppresses_notes(self) -> None:
        with mock.patch.object(dns.quic, "have_quic", False):
            _, _, err = self.run_main(["bench", "--format", "json"])
            self.assertIn("skipping DoH3", err)
            _, _, err = self.run_main(["bench", "--format", "json", "--quiet"])
            self.assertEqual(err, "")


class CompareTests(unittest.TestCase):
    def report(self, tmp, name, rows, version=1):
        path = Path(tmp) / name
        path.write_text(
            json.dumps(
                {
                    "schema_version": version,
                    "results": [
                        {
                            "resolver": {"resolver_id": rid},
                            "score": score,
                            "overall": {"p95_ms": p95, "correctness_pct": 100.0},
                        }
                        for rid, score, p95 in rows
                    ],
                }
            )
        )
        return str(path)

    def run_cmd(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = dnsgauge.main(["compare", *argv])
        return rc, out.getvalue(), err.getvalue()

    def test_compare_json_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a = self.report(tmp, "a.json", [("x", 80.0, 40.0), ("only-a", 70.0, 50.0)])
            b = self.report(tmp, "b.json", [("x", 85.0, 30.0), ("only-b", 60.0, 20.0)])
            rc, out, _ = self.run_cmd(a, b, "--format", "json")
            rows = {r["resolver_id"]: r for r in json.loads(out)["results"]}
            self.assertEqual(rc, 0)
            self.assertEqual((rows["x"]["score_delta"], rows["x"]["p95_delta"]), (5.0, -10.0))
            self.assertEqual((rows["only-a"]["missing"], rows["only-b"]["missing"]), ("B", "A"))
            rc, out, _ = self.run_cmd(a, b)
            self.assertIn("missing in B", out)
            self.assertIn("+5.0", out)

    def test_bad_files_give_error_not_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            good = self.report(tmp, "g.json", [("x", 1.0, 1.0)])
            wrong = self.report(tmp, "w.json", [("x", 1.0, 1.0)], version=2)
            bad = Path(tmp) / "bad.json"
            bad.write_text("{nope")
            for other in [str(Path(tmp) / "missing.json"), str(bad), wrong]:
                rc, out, err = self.run_cmd(good, other)
                self.assertNotEqual(rc, 0)
                self.assertEqual(out, "")
                self.assertIn("dnsgauge: error:", err)


class FamilyTests(unittest.TestCase):
    V6_IDS = {f"{name}-udp-v6" for name in ("cloudflare", "google", "quad9", "adguard", "opendns", "nextdns")}

    def ids(self, mode, route=False):
        with mock.patch.object(dnsgauge.workload, "has_ipv6_route", return_value=route):
            return {r.resolver_id for r in dnsgauge.build_resolvers(dnsgauge.SystemState("linux"), False, [], [], mode)}

    def test_ipv6_defaults_follow_route_in_auto_only(self) -> None:
        self.assertFalse(self.V6_IDS & self.ids("auto"))
        self.assertLessEqual(self.V6_IDS, self.ids("auto", route=True))
        self.assertLessEqual(self.V6_IDS, self.ids("both"))
        self.assertLessEqual(self.V6_IDS, self.ids("ipv6"))
        self.assertFalse(self.V6_IDS & self.ids("ipv4", route=True))

    def test_has_ipv6_route(self) -> None:
        with mock.patch("dns.query.udp") as udp:
            self.assertTrue(REAL_HAS_IPV6_ROUTE())
            self.assertEqual(udp.call_args.args[1], "2606:4700:4700::1111")
            udp.side_effect = dns.exception.Timeout()  # a route exists but nothing answers
            self.assertFalse(REAL_HAS_IPV6_ROUTE())

    def test_family_mode_pins_auto_profiles(self) -> None:
        for mode in ("ipv4", "ipv6"):
            resolvers = dnsgauge.build_resolvers(
                dnsgauge.SystemState("linux"), False, [], ["https://x.example/dns-query"], mode
            )
            self.assertEqual({r.family for r in resolvers}, {mode})

    def test_provider_baseline_prefers_ipv4_udp(self) -> None:
        resolvers = dnsgauge.build_resolvers(dnsgauge.SystemState("linux"), False, [], [], "both")
        self.assertEqual(dnsgauge.choose_baseline_ids(["opendns"], resolvers), ["opendns-udp-v4"])

    def test_doh_client_binds_requested_family(self) -> None:
        for mode, address in (("ipv4", "0.0.0.0"), ("ipv6", "::")):
            with mock.patch("httpx.HTTPTransport") as transport, mock.patch("httpx.Client"):
                dnsgauge.run_measurements([], [], 1, 1.0, 1232, 0, 1, False, family_mode=mode)
            transport.assert_called_once_with(http2=True, verify=True, local_address=address)
        with mock.patch("httpx.HTTPTransport") as transport, mock.patch("httpx.Client"):
            dnsgauge.run_measurements([], [], 1, 1.0, 1232, 0, 1, False)
        transport.assert_not_called()

    def test_family_flag_reaches_run_measurements(self) -> None:
        with (
            mock.patch.object(dnsgauge.cli, "discover_system_state", return_value=dnsgauge.SystemState("linux")),
            mock.patch.object(dnsgauge.cli, "apply_bootstrap_measurements", side_effect=lambda r, *a: r),
            mock.patch.object(dnsgauge.cli, "run_measurements", return_value=[]) as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            dnsgauge.main(["bench", "--workload", "public", "--family", "ipv6", "--format", "json"])
        self.assertEqual(run.call_args.kwargs["family_mode"], "ipv6")


class VpnAndSplitDnsTests(unittest.TestCase):
    def test_scutil_supplemental_block_sets_split_dns(self) -> None:
        self.assertTrue(dnsgauge.parse_scutil_dns(SCUTIL_SAMPLE).split_dns)
        plain = SCUTIL_SAMPLE.replace("resolver #2\n  domain   : corp.example", "resolver #2\n  options  : mdns")
        self.assertFalse(dnsgauge.parse_scutil_dns(plain).split_dns)

    def test_resolvectl_default_route_domain_is_not_split(self) -> None:
        self.assertFalse(dnsgauge.parse_resolvectl_status("Link 2 (eth0)\n    DNS Domain: ~.\n").split_dns)

    def test_scutil_vpn(self) -> None:
        self.assertFalse(dnsgauge.parse_scutil_dns(SCUTIL_SAMPLE).vpn_detected)
        self.assertTrue(dnsgauge.parse_scutil_dns(SCUTIL_SAMPLE.replace("(en0)", "(utun4)")).vpn_detected)

    def test_resolvectl_vpn(self) -> None:
        sample = "Link 3 (WG0)\n    DNS Servers: 10.0.0.1\n"
        self.assertTrue(dnsgauge.parse_resolvectl_status(sample).vpn_detected)
        self.assertFalse(dnsgauge.parse_resolvectl_status(sample.replace("WG0", "eth0")).vpn_detected)
        # a VPN link without resolvers is not one that answers DNS
        self.assertFalse(dnsgauge.parse_resolvectl_status("Link 4 (tun0)\n    Current Scopes: none\n").vpn_detected)

    def test_windows_vpn(self) -> None:
        for alias, expected in (("Work VPN", True), ("ZeroTier One", True), ("Ethernet", False)):
            payload = json.dumps({"InterfaceAlias": alias, "AddressFamily": 2, "ServerAddresses": ["10.0.0.1"]})
            with self.subTest(alias=alias):
                self.assertEqual(dnsgauge.parse_windows_dns_json(payload).vpn_detected, expected)

    def test_vpn_note(self) -> None:
        state = dnsgauge.SystemState(
            "macos", resolvers=[dnsgauge.SystemResolver("10.0.0.1", "ipv4", "utun4")], vpn_detected=True
        )
        with (
            mock.patch("platform.system", return_value="Darwin"),
            mock.patch.object(dnsgauge.system, "run_command", return_value=""),
            mock.patch.object(dnsgauge.system, "parse_scutil_dns", return_value=state),
        ):
            self.assertIn("VPN interface detected", dnsgauge.discover_system_state().notes)


class BrowserCandidateTests(unittest.TestCase):
    def test_macos_firefox_profiles(self) -> None:
        with tempfile.TemporaryDirectory() as home:
            profile = Path(home) / "Library/Application Support/Firefox/Profiles/abc.default-release"
            profile.mkdir(parents=True)
            with (
                mock.patch("platform.system", return_value="Darwin"),
                mock.patch("pathlib.Path.home", return_value=Path(home)),
            ):
                candidates = dnsgauge.browser_history_candidates()
        self.assertIn(("firefox:abc.default-release", str(profile / "places.sqlite"), "firefox"), candidates)


class QuicAvailabilityTests(unittest.TestCase):
    def test_quic_protocols_skipped_with_note_when_aioquic_missing(self) -> None:
        seen = {}

        def fake_build(*args, **kwargs):
            seen["protocols"] = args[5]
            return []

        err = io.StringIO()
        with (
            mock.patch.object(dns.quic, "have_quic", False),
            mock.patch.object(dnsgauge.cli, "discover_system_state", return_value=dnsgauge.SystemState("linux")),
            mock.patch.object(dnsgauge.cli, "build_resolvers", side_effect=fake_build),
            mock.patch("sys.stderr", err),
        ):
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


def answer(rdtype, *texts, rcode=dns.rcode.NOERROR):
    response = dns.message.make_response(dns.message.make_query("example.com", rdtype))
    response.set_rcode(rcode)
    if texts:
        response.answer.append(dns.rrset.from_text_list("example.com.", 60, "IN", rdtype, texts))
    return response


class ValidationExtrasTests(unittest.TestCase):
    def validate(self, baseline_fp, fp, qtype="A", policy="unknown", kind="ok", count=1):
        base = make_measurement("cloudflare-udp-v4", qtype=qtype, answer_count=1, answer_fingerprint=baseline_fp)
        other = make_measurement(
            "x", qtype=qtype, semantic_kind=kind, answer_count=count, answer_fingerprint=fp, policy=policy
        )
        dnsgauge.apply_correctness_validation([base, other], ["cloudflare-udp-v4"])
        return other

    def test_https_fingerprint_ignores_hints_and_ech(self) -> None:
        a = dnsgauge.fingerprint_response(
            answer("HTTPS", "1 . alpn=h2,h3 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1 port=8443")
        )[0]
        b = dnsgauge.fingerprint_response(answer("HTTPS", "1 . alpn=h2,h3 ipv4hint=198.51.100.7 port=8443"))[0]
        c = dnsgauge.fingerprint_response(answer("HTTPS", "1 . alpn=h2 port=8443"))[0]
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(self.validate(a, b, "HTTPS").correctness, "match")
        self.assertEqual(self.validate(a, c, "HTTPS").correctness, "content_mismatch")

    def test_sinkhole_is_blocked_only_when_baseline_is_public(self) -> None:
        for sink in ("0.0.0.0", "127.0.0.1", "10.1.2.3", "192.168.0.1", "100.64.0.9", "169.254.1.1"):
            self.assertEqual(self.validate("A:93.184.216.34", f"A:{sink}").correctness, "blocked", sink)
        self.assertEqual(self.validate("AAAA:2606:4700::1", "AAAA:fd00::1", "AAAA").correctness, "blocked")
        self.assertEqual(self.validate("AAAA:2606:4700::1", "AAAA:::", "AAAA").correctness, "blocked")
        self.assertEqual(self.validate("A:93.184.216.34", "A:10.0.0.1|A:93.184.216.35").correctness, "match")
        self.assertEqual(self.validate("A:10.0.0.5", "A:10.0.0.1").correctness, "match")  # internal name

    def test_filtering_policy_counts_blocks_as_filtered_not_suspicious(self) -> None:
        for policy, filtered in (("adblock", 100.0), ("malware", 100.0), ("unfiltered", 0.0), ("unknown", 0.0)):
            for fp, kind in (("A:0.0.0.0", "ok"), ("", "nxdomain")):
                m = self.validate("A:93.184.216.34", fp, policy=policy, kind=kind, count=1 if fp else 0)
                metrics = dnsgauge.aggregate_metrics([m])
                self.assertNotEqual(m.correctness, "match")
                self.assertEqual(metrics.correctness_pct, 0.0)
                self.assertEqual(
                    (metrics.filtered_pct, metrics.suspicious_pct), (filtered, 100.0 - filtered), (policy, fp)
                )
        profile = dnsgauge.ResolverProfile("a", "AdGuard", "UDP", "94.140.14.14", policy="adblock")
        m = self.validate("A:93.184.216.34", "A:0.0.0.0", policy="adblock")
        result = dnsgauge.summarize_resolver(profile, [m])
        self.assertIn("blocked 100% of queries (adblock policy)", result.caveats)
        row = dnsgauge.bench_rows([result])[0]
        self.assertEqual((row["policy"], row["filtered_pct"]), ("adblock", 100.0))

    def test_default_policies(self) -> None:
        by_provider = {}
        for p in dnsgauge.DEFAULT_RESOLVERS:
            by_provider.setdefault(p.provider, set()).add(p.policy)
        self.assertEqual(
            by_provider,
            {
                "Cloudflare": {"unfiltered"},
                "Google": {"unfiltered"},
                "NextDNS": {"unfiltered"},
                "Quad9": {"malware"},
                "OpenDNS": {"malware"},
                "AdGuard": {"adblock"},
            },
        )
        self.assertEqual(dnsgauge.ResolverProfile("c", "Custom", "UDP", "192.0.2.1").policy, "unknown")


class DnssecProbeTests(unittest.TestCase):
    workload = [dnsgauge.WorkloadEntry("example.com", [("A", 1)], "positive", "public")]

    def run_probe(self, kind="servfail", ok=True, protocol="UDP", **kwargs):
        calls = []

        def query(profile, entry, label, *a, **k):
            calls.append(entry.domain)
            if entry.domain == "dnssec-failed.org":
                return make_measurement(
                    profile.resolver_id, domain=entry.domain, semantic_kind=kind if ok else "timeout", transport_ok=ok
                )
            return make_measurement(profile.resolver_id, domain=entry.domain, **kwargs)

        profile = dnsgauge.ResolverProfile("x", "X", protocol, "192.0.2.1")
        stats = {}
        with mock.patch.object(dnsgauge.runner, "udp_query", side_effect=query):
            measurements = dnsgauge.run_measurements([profile], self.workload, 1, 1.0, 1232, 0, 1, False, stats=stats)
        return measurements, stats["x"], calls, profile

    def test_servfail_means_validating_and_probe_is_not_measured(self) -> None:
        measurements, state, calls, _ = self.run_probe("servfail")
        self.assertIs(state.dnssec_validating, True)
        self.assertEqual(calls, ["example.com", "dnssec-failed.org"])
        self.assertEqual([m.domain for m in measurements], ["example.com"])

    def test_noerror_timeout_and_other_results(self) -> None:
        self.assertIs(self.run_probe("ok")[1].dnssec_validating, False)
        self.assertIsNone(self.run_probe("ok", ok=False)[1].dnssec_validating)
        self.assertIsNone(self.run_probe("nxdomain")[1].dnssec_validating)

    def test_caveat_only_when_not_validating(self) -> None:
        for kind, expect in (("ok", True), ("servfail", False)):
            measurements, state, _, profile = self.run_probe(kind)
            result = dnsgauge.summarize_resolver(profile, measurements, state)
            self.assertEqual("does not validate DNSSEC" in result.caveats, expect)
            self.assertIn("dnssec_validating", dnsgauge.bench_rows([result])[0])

    def test_skipped_by_flag_and_by_open_breaker(self) -> None:
        profile = dnsgauge.ResolverProfile("x", "X", "UDP", "192.0.2.1")
        for kwargs in ({"dnssec_check": False}, {"max_consecutive_failures": 1}):
            calls, stats = [], {}

            def query(profile, entry, label, *a, calls=calls, **k):
                calls.append(entry.domain)
                return make_measurement(
                    profile.resolver_id, domain=entry.domain, transport_ok=False, semantic_kind="timeout"
                )

            with mock.patch.object(dnsgauge.runner, "udp_query", side_effect=query):
                dnsgauge.run_measurements([profile], self.workload, 2, 1.0, 1232, 0, 1, False, stats=stats, **kwargs)
            self.assertNotIn("dnssec-failed.org", calls, kwargs)
            self.assertIsNone(stats["x"].dnssec_validating)

    def test_flag_parsing(self) -> None:
        self.assertTrue(dnsgauge.parse_args([]).dnssec_check)
        self.assertFalse(dnsgauge.parse_args(["--no-dnssec-check"]).dnssec_check)


class DefaultWorkloadTests(unittest.TestCase):
    def test_default_is_public_and_never_reads_history(self) -> None:
        args = dnsgauge.parse_args([])
        self.assertEqual(args.workload, "public")
        with mock.patch.object(dnsgauge.workload, "load_browser_domains") as browser:
            _, meta = dnsgauge.build_workload(args.workload, None, [("A", 1)], 5, 1)
        browser.assert_not_called()
        self.assertEqual(meta["selected_source"], "public")

    def test_auto_and_browser_stay_available(self) -> None:
        for mode in ("auto", "browser"):
            self.assertEqual(dnsgauge.parse_args(["--workload", mode]).workload, mode)
