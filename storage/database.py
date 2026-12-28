"""SQLite 本地存储：任务 / 候选 / 每轮记录 / ASN 缓存 / 目标验证 / 测速。

- WAL + 全局写锁：后台扫描线程实时写入，界面线程读取，不冲突；
- 候选以 (task, ip, port, tls) 唯一，重复写入走 upsert，不产生重复结果；
- 任务行同时充当断点：status + next_index + 配置指纹 + 随机样本，
  异常退出后可核验配置再恢复，不拼接不同配置的数据。
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from core.asn_lookup import AsnInfo
from core.probe import utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'running',
    phase TEXT NOT NULL DEFAULT 'scan',
    scan_mode TEXT NOT NULL,
    config_json TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    sample_json TEXT,
    baseline_ip TEXT,
    baseline_evidence_json TEXT,
    networks_source TEXT,
    total_units INTEGER NOT NULL DEFAULT 0,
    next_index INTEGER NOT NULL DEFAULT 0,
    scanned INTEGER NOT NULL DEFAULT 0,
    succeeded INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    candidate_count INTEGER NOT NULL DEFAULT 0,
    error TEXT
);
CREATE TABLE IF NOT EXISTS candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    port INTEGER NOT NULL,
    tls INTEGER NOT NULL,
    host TEXT NOT NULL,
    discovery_exit_ip TEXT,
    colo TEXT DEFAULT '',
    loc TEXT DEFAULT '',
    tier TEXT DEFAULT '普通候选',
    basis_json TEXT DEFAULT '[]',
    stats_json TEXT DEFAULT '{}',
    speed_stats_json TEXT DEFAULT '{}',
    score REAL,
    score_json TEXT DEFAULT '{}',
    asn_json TEXT,
    target_json TEXT,
    scanned_at TEXT,
    UNIQUE(task_id, ip, port, tls)
);
CREATE TABLE IF NOT EXISTS rounds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,           -- discovery / retest
    round_no INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    tcp_ms REAL, tls_ms REAL, ttfb_ms REAL, total_ms REAL,
    http_status INTEGER,
    exit_ip TEXT, colo TEXT, loc TEXT,
    exit_diff INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    tested_at TEXT,
    UNIQUE(candidate_id, kind, round_no)
);
CREATE TABLE IF NOT EXISTS speed_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
    run_no INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    speed_mb_per_s REAL,
    received_bytes INTEGER DEFAULT 0,
    elapsed_s REAL DEFAULT 0,
    source_url TEXT,
    error TEXT,
    tested_at TEXT,
    UNIQUE(candidate_id, run_no)
);
CREATE TABLE IF NOT EXISTS target_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id INTEGER NOT NULL REFERENCES candidates(id) ON DELETE CASCADE,
    run_no INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    tcp_ms REAL, tls_ms REAL, ttfb_ms REAL, total_ms REAL,
    http_status INTEGER,
    cert_valid INTEGER,
    error TEXT,
    tested_at TEXT,
    UNIQUE(candidate_id, run_no)
);
CREATE TABLE IF NOT EXISTS asn_cache (
    ip TEXT PRIMARY KEY,
    asn INTEGER, org TEXT, isp TEXT, country TEXT,
    source TEXT, queried_at TEXT
);
"""


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---------- 任务 ----------
    def create_task(self, *, scan_mode: str, config: dict, fingerprint: str,
                    sample_indices, baseline_ip: str, baseline_evidence: dict,
                    networks_source: str, total_units: int) -> int:
        now = utc_now()
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO tasks (created_at, updated_at, scan_mode, config_json,
                   fingerprint, sample_json, baseline_ip, baseline_evidence_json,
                   networks_source, total_units)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (now, now, scan_mode, json.dumps(config, ensure_ascii=False), fingerprint,
                 json.dumps(sample_indices) if sample_indices is not None else None,
                 baseline_ip, json.dumps(baseline_evidence, ensure_ascii=False),
                 networks_source, total_units),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def update_task(self, task_id: int, **fields) -> None:
        allowed = {"status", "phase", "next_index", "scanned", "succeeded",
                   "failed", "candidate_count", "error", "total_units"}
        items = [(k, v) for k, v in fields.items() if k in allowed]
        if not items:
            return
        sets = ", ".join(f"{k}=?" for k, _ in items) + ", updated_at=?"
        with self._lock:
            self._conn.execute(
                f"UPDATE tasks SET {sets} WHERE id=?",
                [v for _, v in items] + [utc_now(), task_id],
            )
            self._conn.commit()

    def get_task(self, task_id: int) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
        return self._task_dict(row) if row else None

    def list_tasks(self, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tasks ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._task_dict(r) for r in rows]

    def resumable_tasks(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tasks WHERE status IN ('running','paused','interrupted') "
                "ORDER BY id DESC"
            ).fetchall()
        return [self._task_dict(r) for r in rows]

    def delete_task(self, task_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM tasks WHERE id=?", (task_id,))
            self._conn.commit()

    @staticmethod
    def _task_dict(row) -> dict:
        d = dict(row)
        d["config"] = json.loads(d.pop("config_json") or "{}")
        sample = d.pop("sample_json")
        d["sample_indices"] = json.loads(sample) if sample else None
        evidence = d.pop("baseline_evidence_json")
        d["baseline_evidence"] = json.loads(evidence) if evidence else {}
        return d

    # ---------- 候选与每轮记录 ----------
    def upsert_candidate(self, task_id: int, *, ip: str, port: int, tls: bool,
                         host: str, discovery_exit_ip: str, colo: str, loc: str,
                         scanned_at: str) -> int:
        with self._lock:
            self._conn.execute(
                """INSERT INTO candidates (task_id, ip, port, tls, host,
                       discovery_exit_ip, colo, loc, scanned_at)
                   VALUES (?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(task_id, ip, port, tls) DO UPDATE SET
                       discovery_exit_ip=excluded.discovery_exit_ip,
                       colo=excluded.colo, loc=excluded.loc,
                       scanned_at=excluded.scanned_at""",
                (task_id, ip, port, int(tls), host, discovery_exit_ip, colo, loc, scanned_at),
            )
            row = self._conn.execute(
                "SELECT id FROM candidates WHERE task_id=? AND ip=? AND port=? AND tls=?",
                (task_id, ip, port, int(tls)),
            ).fetchone()
            self._conn.commit()
            return int(row["id"])

    def save_round(self, candidate_id: int, kind: str, round_no: int, r: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO rounds
                   (candidate_id, kind, round_no, ok, tcp_ms, tls_ms, ttfb_ms,
                    total_ms, http_status, exit_ip, colo, loc, exit_diff, error, tested_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (candidate_id, kind, round_no, int(bool(r.get("ok"))), r.get("tcp_ms"),
                 r.get("tls_ms"), r.get("ttfb_ms"), r.get("total_ms"),
                 r.get("http_status"), r.get("exit_ip"), r.get("colo", ""),
                 r.get("loc", ""), int(bool(r.get("exit_diff"))), r.get("error"),
                 r.get("tested_at")),
            )
            self._conn.commit()

    def save_speed_run(self, candidate_id: int, run_no: int, r: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO speed_runs
                   (candidate_id, run_no, ok, speed_mb_per_s, received_bytes,
                    elapsed_s, source_url, error, tested_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (candidate_id, run_no, int(bool(r.get("ok"))), r.get("speed_mb_per_s"),
                 r.get("received_bytes", 0), r.get("elapsed_s", 0),
                 r.get("source_url", ""), r.get("error"), r.get("tested_at")),
            )
            self._conn.commit()

    def save_target_run(self, candidate_id: int, run_no: int, r: dict) -> None:
        cert = r.get("cert_valid")
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO target_runs
                   (candidate_id, run_no, ok, tcp_ms, tls_ms, ttfb_ms, total_ms,
                    http_status, cert_valid, error, tested_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (candidate_id, run_no, int(bool(r.get("ok"))), r.get("tcp_ms"),
                 r.get("tls_ms"), r.get("ttfb_ms"), r.get("total_ms"),
                 r.get("http_status"), None if cert is None else int(bool(cert)),
                 r.get("error"), r.get("tested_at")),
            )
            self._conn.commit()

    def update_candidate_result(self, candidate_id: int, *, tier: str, basis: list,
                                stats: dict, speed_stats: dict, score, score_detail: dict,
                                asn: Optional[dict], target: Optional[dict],
                                colo: str = "", loc: str = "") -> None:
        with self._lock:
            self._conn.execute(
                """UPDATE candidates SET tier=?, basis_json=?, stats_json=?,
                   speed_stats_json=?, score=?, score_json=?, asn_json=?,
                   target_json=?, colo=CASE WHEN ?<>'' THEN ? ELSE colo END,
                   loc=CASE WHEN ?<>'' THEN ? ELSE loc END
                   WHERE id=?""",
                (tier, json.dumps(basis, ensure_ascii=False),
                 json.dumps(stats, ensure_ascii=False),
                 json.dumps(speed_stats, ensure_ascii=False), score,
                 json.dumps(score_detail, ensure_ascii=False),
                 json.dumps(asn, ensure_ascii=False) if asn else None,
                 json.dumps(target, ensure_ascii=False) if target else None,
                 colo, colo, loc, loc, candidate_id),
            )
            self._conn.commit()

    def delete_candidate(self, candidate_id: int) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM candidates WHERE id=?", (candidate_id,))
            self._conn.commit()

    def list_candidates(self, task_id: int) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM candidates WHERE task_id=? ORDER BY score DESC, ip",
                (task_id,),
            ).fetchall()
        return [self._candidate_dict(r) for r in rows]

    def candidate_detail(self, candidate_id: int) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM candidates WHERE id=?", (candidate_id,)
            ).fetchone()
            if not row:
                return None
            detail = self._candidate_dict(row)
            for key, table in (("rounds", "rounds"), ("speed_runs", "speed_runs"),
                               ("target_runs", "target_runs")):
                detail[key] = [dict(r) for r in self._conn.execute(
                    f"SELECT * FROM {table} WHERE candidate_id=? ORDER BY id",
                    (candidate_id,),
                ).fetchall()]
        return detail

    @staticmethod
    def _candidate_dict(row) -> dict:
        d = dict(row)
        d["tls"] = bool(d["tls"])
        d["basis"] = json.loads(d.pop("basis_json") or "[]")
        d["stats"] = json.loads(d.pop("stats_json") or "{}")
        d["speed_stats"] = json.loads(d.pop("speed_stats_json") or "{}")
        d["score_detail"] = json.loads(d.pop("score_json") or "{}")
        asn = d.pop("asn_json")
        d["asn"] = json.loads(asn) if asn else None
        target = d.pop("target_json")
        d["target"] = json.loads(target) if target else None
        return d

    def compare_tasks(self, task_a: int, task_b: int) -> dict:
        """比较两次扫描的候选集合与共同候选的评分变化。"""
        a = {(c["ip"], c["port"]): c for c in self.list_candidates(task_a)}
        b = {(c["ip"], c["port"]): c for c in self.list_candidates(task_b)}
        common = []
        for key in sorted(set(a) & set(b)):
            common.append({
                "ip": key[0], "port": key[1],
                "score_a": a[key]["score"], "score_b": b[key]["score"],
                "tier_a": a[key]["tier"], "tier_b": b[key]["tier"],
            })
        return {
            "only_a": sorted(f"{ip}:{port}" for ip, port in set(a) - set(b)),
            "only_b": sorted(f"{ip}:{port}" for ip, port in set(b) - set(a)),
            "common": common,
        }

    # ---------- ASN 缓存 ----------
    def get_asn(self, ip: str) -> Optional[AsnInfo]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM asn_cache WHERE ip=?", (ip,)).fetchone()
        if not row:
            return None
        return AsnInfo(ip=ip, asn=row["asn"], org=row["org"] or "", isp=row["isp"] or "",
                       country=row["country"] or "", source=row["source"] or "",
                       queried_at=row["queried_at"] or "")

    def put_asn(self, info: AsnInfo) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO asn_cache
                   (ip, asn, org, isp, country, source, queried_at)
                   VALUES (?,?,?,?,?,?,?)""",
                (info.ip, info.asn, info.org, info.isp, info.country,
                 info.source, info.queried_at),
            )
            self._conn.commit()
