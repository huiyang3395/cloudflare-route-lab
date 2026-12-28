#!/usr/bin/env python3
"""Cloudflare 线路实验室入口。双击 EXE 直接打开图形界面，无命令行窗口。"""
import sys

if sys.version_info < (3, 11):
    print("需要 Python 3.11 或更高版本。")
    raise SystemExit(1)


def main() -> int:
    if "--version" in sys.argv:
        from config.settings import APP_NAME, VERSION
        print(f"{APP_NAME} v{VERSION}")
        return 0
    if "--self-test" in sys.argv:
        # 无界面自检：导入全部模块、建临时数据库、跑一遍统计与导出
        import tempfile
        from pathlib import Path

        from core.classifier import classify
        from core.metrics import compute_score, summarize_rounds
        from exporters.export import export_csv, export_json, export_txt
        from storage.database import Database

        rounds = [{"ok": True, "tcp_ms": 30.0 + i, "tls_ms": 20.0,
                   "ttfb_ms": 60.0, "total_ms": 80.0, "exit_diff": True}
                  for i in range(3)]
        stats = summarize_rounds(rounds)
        assert stats.success_rate == 1.0 and stats.latency_median_ms == 31.0
        assert classify(stats).tier in ("疑似特殊线路", "稳定优选线路")
        assert compute_score(stats).total is not None
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "t.db")
            task_id = db.create_task(
                scan_mode="random", config={}, fingerprint="x",
                sample_indices=[1], baseline_ip="1.2.3.4",
                baseline_evidence={}, networks_source="test", total_units=1)
            cid = db.upsert_candidate(
                task_id, ip="104.16.0.1", port=443, tls=True,
                host="speed.cloudflare.com", discovery_exit_ip="5.6.7.8",
                colo="HKG", loc="HK", scanned_at="2026-01-01T00:00:00+00:00")
            db.update_candidate_result(
                cid, tier="疑似特殊线路", basis=["自检"], stats=stats.to_dict(),
                speed_stats={}, score=90.0, score_detail={}, asn=None, target=None)
            candidates = db.list_candidates(task_id)
            export_csv(candidates, Path(tmp) / "a.csv")
            export_json(candidates, Path(tmp) / "a.json")
            export_txt(candidates, Path(tmp) / "a.txt")
            db.close()
        print("self-test OK")
        return 0
    from ui.main_window import launch
    launch()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
