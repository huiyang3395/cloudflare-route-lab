"""核心逻辑测试：全部 Mock/本地样本，不执行真实大规模网络扫描。"""
import asyncio
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from core.asn_lookup import AsnInfo, match_operator_rules, parse_ipapi, parse_ipwhois
from core.baseline import (
    BaselineEvidence, ip_in_networks, normalize_test_host, parse_networks_text,
    parse_public_ipv4, parse_speed_url,
)
from core.classifier import Thresholds, classify
from core.metrics import (
    compute_score, mad, mb_per_s, median, summarize_rounds, summarize_speed,
)
from core.probe import Endpoint, ProbeRound, parse_endpoints
from core.scanner import ScanConfig, ScanEngine, index_to_ip, iter_targets, sample_indices
from core.trace import decode_chunked, parse_http_headers, parse_trace
from exporters.export import (
    connection_params_text, export_csv, export_json, export_txt, mihomo_snippet,
)
from storage.checkpoint import config_fingerprint, verify_resume
from storage.database import Database


def make_rounds(tcp_list, diff=True):
    return [{"ok": tcp is not None, "tcp_ms": tcp, "tls_ms": 10.0,
             "ttfb_ms": 50.0, "total_ms": 70.0, "exit_diff": diff}
            for tcp in tcp_list]


class TestMetrics(unittest.TestCase):
    def test_median_and_mad(self):
        self.assertEqual(median([30, 10, 20]), 20)
        self.assertEqual(mad([10, 20, 30]), 10)
        self.assertIsNone(median([]))

    def test_success_rate_keeps_failures_in_denominator(self):
        stats = summarize_rounds(make_rounds([30.0, None, 34.0]))
        self.assertAlmostEqual(stats.success_rate, 2 / 3)
        self.assertEqual(stats.latency_median_ms, 32.0)
        self.assertTrue(stats.data_sufficient)  # 3 轮中 2 轮成功，数据量足够

    def test_speed_units(self):
        self.assertEqual(mb_per_s(10_000_000, 2.0), 5.0)  # MB/s
        speed = summarize_speed([5.0, None, 7.0])
        self.assertEqual(speed.median_mb_per_s, 6.0)
        self.assertEqual(speed.median_mbps, 48.0)
        self.assertEqual(speed.failures, 1)

    def test_score_renormalizes_missing_speed(self):
        stats = summarize_rounds(make_rounds([30.0, 31.0, 32.0]))
        score = compute_score(stats, summarize_speed([]))
        self.assertIn("speed", score.missing)
        self.assertAlmostEqual(sum(score.weights_used.values()), 1.0, places=3)
        self.assertGreater(score.total, 90)

    def test_score_with_speed(self):
        stats = summarize_rounds(make_rounds([30.0, 31.0, 32.0]))
        score = compute_score(stats, summarize_speed([10.0]))
        self.assertEqual(score.missing, [])
        self.assertIn("speed", score.parts)


class TestClassifier(unittest.TestCase):
    def test_single_diff_is_only_candidate(self):
        stats = summarize_rounds(make_rounds([30.0]))
        self.assertEqual(classify(stats).tier, "普通候选")

    def test_persistent_diff_suspected(self):
        stats = summarize_rounds(make_rounds([200.0, 210.0, 205.0]))
        result = classify(stats)
        self.assertEqual(result.tier, "疑似特殊线路")
        self.assertTrue(any("出口与基准不同" in b for b in result.basis))

    def test_stable_requires_all_thresholds(self):
        stats = summarize_rounds(make_rounds([30.0, 31.0, 32.0]))
        self.assertEqual(classify(stats).tier, "稳定优选线路")
        # 目标验证启用但未通过 -> 不能稳定优选
        result = classify(stats, target_enabled=True, target_passed=False)
        self.assertEqual(result.tier, "疑似特殊线路")

    def test_no_thresholds_no_stable(self):
        stats = summarize_rounds(make_rounds([30.0, 31.0, 32.0]))
        th = Thresholds(enabled=False)
        self.assertEqual(classify(stats, thresholds=th).tier, "疑似特殊线路")

    def test_intermittent_diff_not_suspected(self):
        rounds = make_rounds([30.0, 31.0, 32.0])
        rounds[1]["exit_diff"] = False
        stats = summarize_rounds(rounds)
        self.assertEqual(classify(stats).tier, "普通候选")


class TestBaselineAndParsing(unittest.TestCase):
    def test_networks_parse_and_membership(self):
        networks = parse_networks_text("104.16.0.0/13\n# comment\n172.64.0.0/13\n")
        self.assertEqual(len(networks), 2)
        self.assertTrue(ip_in_networks("104.20.1.1", networks))
        self.assertFalse(ip_in_networks("8.8.8.8", networks))

    def test_baseline_consistency(self):
        ev = BaselineEvidence(cloudflare_ip="1.2.3.4",
                              domestic=[("3322", "1.2.3.4"), ("DNSPod", "5.6.7.8")])
        self.assertTrue(ev.consistent)
        ev2 = BaselineEvidence(cloudflare_ip="1.2.3.4",
                               domestic=[("3322", "9.9.9.9")])
        self.assertFalse(ev2.consistent)
        self.assertEqual(len(ev2.candidates), 2)

    def test_host_and_speed_url_validation(self):
        self.assertEqual(normalize_test_host("Speed.Cloudflare.com."),
                         "speed.cloudflare.com")
        with self.assertRaises(ValueError):
            normalize_test_host("104.16.0.1")
        with self.assertRaises(ValueError):
            parse_speed_url("http://example.com/file")
        host, path = parse_speed_url("https://speedtest.fgfw.eu.org/500m")
        self.assertEqual((host, path), ("speedtest.fgfw.eu.org", "/500m"))

    def test_parse_public_ipv4(self):
        self.assertEqual(str(parse_public_ipv4("1.2.3.4")), "1.2.3.4")
        with self.assertRaises(ValueError):
            parse_public_ipv4("192.168.1.1")

    def test_endpoints(self):
        eps = parse_endpoints("443,80,8443,2052")
        self.assertEqual([(e.port, e.tls) for e in eps],
                         [(443, True), (80, False), (8443, True), (2052, False)])
        self.assertEqual(parse_endpoints("1234:https")[0], Endpoint(1234, True))

    def test_trace_and_http_parse(self):
        trace = parse_trace(b"ip=1.2.3.4\ncolo=HKG\nloc=HK\nuag=ignored\n")
        self.assertEqual(trace["colo"], "HKG")
        self.assertNotIn("uag", trace)
        status, headers = parse_http_headers(b"HTTP/1.1 200 OK\r\nContent-Length: 5")
        self.assertEqual(status, 200)
        self.assertEqual(decode_chunked(b"5\r\nhello\r\n0\r\n\r\n"), b"hello")


class TestAsn(unittest.TestCase):
    def test_parse_providers(self):
        info = parse_ipwhois("104.16.0.1", {
            "success": True, "country_code": "US",
            "connection": {"asn": 13335, "org": "Cloudflare, Inc.", "isp": "Cloudflare"}})
        self.assertTrue(info.ok)
        self.assertEqual(info.asn, 13335)
        info2 = parse_ipapi("104.16.0.1", {
            "status": "success", "as": "AS13335 Cloudflare, Inc.",
            "org": "", "isp": "Cloudflare", "countryCode": "US"})
        self.assertEqual(info2.asn, 13335)
        bad = parse_ipwhois("1.1.1.1", {"success": False, "message": "no"})
        self.assertFalse(bad.ok)

    def test_operator_rules_user_maintained(self):
        info = AsnInfo(ip="1.2.3.4", asn=9808, org="Example")
        self.assertEqual(match_operator_rules(info, {"某运营商": [9808]}), "某运营商")
        self.assertIsNone(match_operator_rules(info, {}))


class TestSampling(unittest.TestCase):
    def setUp(self):
        self.networks = [ipaddress.IPv4Network("104.16.0.0/30"),
                         ipaddress.IPv4Network("172.64.0.0/30")]

    def test_sample_unique_sorted_in_range(self):
        idx = sample_indices(1000, 50)
        self.assertEqual(len(idx), 50)
        self.assertEqual(idx, sorted(set(idx)))

    def test_index_to_ip(self):
        self.assertEqual(index_to_ip(self.networks, 0), "104.16.0.0")
        self.assertEqual(index_to_ip(self.networks, 4), "172.64.0.0")

    def test_iter_targets_resume_offset(self):
        eps = [Endpoint(443, True), Endpoint(80, False)]
        items = list(iter_targets(self.networks, eps, None, start_index=3))
        self.assertEqual(items[0][0], 3)
        self.assertEqual(len(items), 16 - 3)  # 8 IP x 2 端点
        sampled = list(iter_targets(self.networks, eps, [1, 5], start_index=0))
        self.assertEqual([i[1] for i in sampled],
                         ["104.16.0.1", "104.16.0.1", "172.64.0.1", "172.64.0.1"])


class TestStorageExportCheckpoint(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "history.db")
        self.task_id = self.db.create_task(
            scan_mode="random", config={"host": "speed.cloudflare.com"},
            fingerprint="fp", sample_indices=[1, 2], baseline_ip="1.2.3.4",
            baseline_evidence={}, networks_source="test", total_units=2)
        self.cid = self.db.upsert_candidate(
            self.task_id, ip="104.16.0.1", port=443, tls=True,
            host="speed.cloudflare.com", discovery_exit_ip="5.6.7.8",
            colo="HKG", loc="HK", scanned_at="2026-01-01T00:00:00+00:00")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_upsert_no_duplicates_and_rounds(self):
        again = self.db.upsert_candidate(
            self.task_id, ip="104.16.0.1", port=443, tls=True,
            host="speed.cloudflare.com", discovery_exit_ip="5.6.7.9",
            colo="SIN", loc="SG", scanned_at="2026-01-01T01:00:00+00:00")
        self.assertEqual(again, self.cid)
        self.assertEqual(len(self.db.list_candidates(self.task_id)), 1)
        for i in range(1, 4):
            self.db.save_round(self.cid, "retest", i, {
                "ok": True, "tcp_ms": 30.0, "tls_ms": 10.0, "ttfb_ms": 50.0,
                "total_ms": 70.0, "http_status": 200, "exit_ip": "5.6.7.8",
                "colo": "HKG", "loc": "HK", "exit_diff": True, "error": None,
                "tested_at": "2026-01-01T00:00:00+00:00"})
        detail = self.db.candidate_detail(self.cid)
        self.assertEqual(len(detail["rounds"]), 3)

    def test_exports(self):
        stats = summarize_rounds(make_rounds([30.0, 31.0, 32.0]))
        self.db.update_candidate_result(
            self.cid, tier="稳定优选线路", basis=["依据"], stats=stats.to_dict(),
            speed_stats=summarize_speed([5.0]).to_dict(), score=95.0,
            score_detail={}, asn={"asn": 13335, "org": "Cloudflare"},
            target={"passed": True})
        candidates = self.db.list_candidates(self.task_id)
        base = Path(self.tmp.name)
        export_csv(candidates, base / "a.csv")
        self.assertIn("IP地址", (base / "a.csv").read_text(encoding="utf-8-sig"))
        export_csv(candidates, base / "legacy.csv", legacy=True)
        self.assertIn("候选IP", (base / "legacy.csv").read_text(encoding="utf-8-sig"))
        export_json(candidates, base / "a.json", self.db.get_task(self.task_id))
        payload = json.loads((base / "a.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["candidates"][0]["ip"], "104.16.0.1")
        export_txt(candidates, base / "a.txt")
        self.assertIn("不是完整代理协议配置", (base / "a.txt").read_text(encoding="utf-8"))
        self.assertIn("SNI: speed.cloudflare.com", connection_params_text(candidates[0]))

    def test_mihomo_requires_user_credentials(self):
        candidate = self.db.list_candidates(self.task_id)[0]
        with self.assertRaises(ValueError):
            mihomo_snippet(candidate, protocol="vless", uuid="")
        snippet = mihomo_snippet(candidate, protocol="vless",
                                 uuid="00000000-0000-0000-0000-000000000000")
        self.assertIn("server: 104.16.0.1", snippet)

    def test_checkpoint_verify(self):
        config = {"scan_mode": "random", "ports": "443",
                  "host": "speed.cloudflare.com", "rounds": 3}
        fp = config_fingerprint(config, "netfp", [1, 2])
        task = {"fingerprint": fp, "status": "paused"}
        self.assertTrue(verify_resume(task, fp)[0])
        other = config_fingerprint({**config, "ports": "8443"}, "netfp", [1, 2])
        self.assertFalse(verify_resume(task, other)[0])

    def test_compare_and_delete(self):
        other = self.db.create_task(
            scan_mode="random", config={}, fingerprint="fp2", sample_indices=[],
            baseline_ip="1.2.3.4", baseline_evidence={},
            networks_source="test", total_units=0)
        result = self.db.compare_tasks(self.task_id, other)
        self.assertEqual(result["only_a"], ["104.16.0.1:443"])
        self.db.delete_task(other)
        self.assertIsNone(self.db.get_task(other))

    def test_asn_cache(self):
        self.db.put_asn(AsnInfo(ip="104.16.0.1", asn=13335, org="Cloudflare",
                                source="test"))
        cached = self.db.get_asn("104.16.0.1")
        self.assertEqual(cached.asn, 13335)


class TestEngineWithMockProbe(unittest.TestCase):
    def test_full_pipeline_mock(self):
        """Mock 探测跑通：发现→3轮复测→评分分级→入库。"""
        async def fake_probe(ip, endpoint, baseline_ip):
            return ProbeRound(
                target_ip=ip, port=endpoint.port, tls=endpoint.tls, ok=True,
                tcp_ok=True, tls_ok=True, http_ok=True, tcp_ms=30.0, tls_ms=15.0,
                ttfb_ms=55.0, total_ms=75.0, http_status=200,
                exit_ip="5.6.7.8", colo="HKG", loc="HK", exit_diff=True)

        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "h.db")
                events = []
                config = ScanConfig(
                    sample_size=5, concurrency=5, rounds=3, round_interval_s=0,
                    asn_enabled=False, baseline_recheck_s=0,
                    confirmed_baseline="1.2.3.4", rate_limit_per_s=0)
                engine = ScanEngine(config, db, events.append, probe_fn=fake_probe)
                # Mock 掉网段/Host/基准的网络部分，只测引擎流水线
                import core.scanner as scanner
                orig_fetch = scanner.fetch_cloudflare_networks
                orig_validate = scanner.validate_cloudflare_host
                orig_evidence = scanner.collect_baseline_evidence
                scanner.fetch_cloudflare_networks = lambda timeout=15.0: (
                    [ipaddress.IPv4Network("104.16.0.0/24")], "mock")
                async def fake_validate(host, networks):
                    return ["104.16.0.1"]
                async def fake_evidence(ctx, timeout, connect):
                    return BaselineEvidence(
                        cloudflare_ip="1.2.3.4", domestic=[("mock", "1.2.3.4")])
                scanner.validate_cloudflare_host = fake_validate
                scanner.collect_baseline_evidence = fake_evidence
                try:
                    task_id = await engine.run()
                finally:
                    scanner.fetch_cloudflare_networks = orig_fetch
                    scanner.validate_cloudflare_host = orig_validate
                    scanner.collect_baseline_evidence = orig_evidence
                task = db.get_task(task_id)
                candidates = db.list_candidates(task_id)
                db.close()
                return task, candidates, events

        task, candidates, events = asyncio.run(scenario())
        self.assertEqual(task["status"], "completed")
        self.assertEqual(len(candidates), 5)
        self.assertTrue(all(c["tier"] == "稳定优选线路" for c in candidates))
        self.assertTrue(all(c["score"] is not None for c in candidates))
        self.assertTrue(any(e["type"] == "done" for e in events))

    def test_full_scan_requires_confirmation(self):
        async def scenario():
            with tempfile.TemporaryDirectory() as tmp:
                db = Database(Path(tmp) / "h.db")
                engine = ScanEngine(ScanConfig(scan_mode="full"), db, lambda e: None)
                with self.assertRaises(ValueError):
                    await engine.run()
                db.close()
        asyncio.run(scenario())

    def test_pause_stop_controls(self):
        engine = ScanEngine(ScanConfig(), db=None, on_event=lambda e: None)
        engine.pause()
        self.assertFalse(engine._pause.is_set())
        engine.resume()
        self.assertTrue(engine._pause.is_set())
        engine.stop()
        self.assertTrue(engine._stopped)


if __name__ == "__main__":
    unittest.main()
