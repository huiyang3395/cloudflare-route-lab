"""多轮测试统计与综合评分。

原则：
- 失败轮次保留在分母中，成功率不虚高；
- 延迟用中位数 + MAD，不用最低值冒充稳定性；
- 缺失指标（如未测速）重新归一化权重，不当作 0 分，也不虚构分数；
- 速度统一以 MB/s（兆字节/秒）存储，Mbps = MB/s * 8，字段名写全。
"""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, field
from typing import Iterable, Optional, Sequence


def median(values: Sequence[float]) -> Optional[float]:
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    return float(statistics.median(vals))


def mad(values: Sequence[float]) -> Optional[float]:
    """Median Absolute Deviation，中位绝对偏差。"""
    vals = [v for v in values if v is not None]
    if not vals:
        return None
    med = statistics.median(vals)
    return float(statistics.median([abs(v - med) for v in vals]))


@dataclass
class RoundStats:
    total_rounds: int = 0
    success_rounds: int = 0
    success_rate: Optional[float] = None  # 0..1
    latency_median_ms: Optional[float] = None
    latency_min_ms: Optional[float] = None
    latency_max_ms: Optional[float] = None
    jitter_mad_ms: Optional[float] = None
    tls_median_ms: Optional[float] = None
    ttfb_median_ms: Optional[float] = None
    total_median_ms: Optional[float] = None
    diff_exit_rounds: int = 0  # 出口与基准不同的成功轮数
    data_sufficient: bool = False

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def summarize_rounds(rounds: Sequence[dict]) -> RoundStats:
    """rounds: 每轮 dict，含 ok / tcp_ms / tls_ms / ttfb_ms / total_ms / exit_diff。"""
    total = len(rounds)
    ok_rounds = [r for r in rounds if r.get("ok")]
    tcp = [r["tcp_ms"] for r in ok_rounds if r.get("tcp_ms") is not None]
    stats = RoundStats(
        total_rounds=total,
        success_rounds=len(ok_rounds),
        success_rate=(len(ok_rounds) / total) if total else None,
        latency_median_ms=median(tcp),
        latency_min_ms=min(tcp) if tcp else None,
        latency_max_ms=max(tcp) if tcp else None,
        jitter_mad_ms=mad(tcp),
        tls_median_ms=median([r["tls_ms"] for r in ok_rounds if r.get("tls_ms") is not None]),
        ttfb_median_ms=median([r["ttfb_ms"] for r in ok_rounds if r.get("ttfb_ms") is not None]),
        total_median_ms=median([r["total_ms"] for r in ok_rounds if r.get("total_ms") is not None]),
        diff_exit_rounds=sum(1 for r in ok_rounds if r.get("exit_diff")),
        data_sufficient=total >= 3 and len(ok_rounds) >= 2,
    )
    return stats


@dataclass
class SpeedStats:
    runs: int = 0
    failures: int = 0
    median_mb_per_s: Optional[float] = None
    min_mb_per_s: Optional[float] = None
    max_mb_per_s: Optional[float] = None

    @property
    def median_mbps(self) -> Optional[float]:
        if self.median_mb_per_s is None:
            return None
        return round(self.median_mb_per_s * 8, 3)

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["median_mbps"] = self.median_mbps
        return d


def summarize_speed(speeds_mb_per_s: Sequence[Optional[float]]) -> SpeedStats:
    ok = [s for s in speeds_mb_per_s if s is not None]
    return SpeedStats(
        runs=len(speeds_mb_per_s),
        failures=len(speeds_mb_per_s) - len(ok),
        median_mb_per_s=median(ok),
        min_mb_per_s=min(ok) if ok else None,
        max_mb_per_s=max(ok) if ok else None,
    )


def mb_per_s(received_bytes: int, elapsed_s: float) -> float:
    if elapsed_s <= 0:
        raise ValueError("elapsed 必须为正")
    return received_bytes / 1_000_000 / elapsed_s


# ---- 综合评分：公式公开、可复算 ----
# 成功率：rate * 100
# 延迟：30ms 及以下 100 分，300ms 及以上 0 分，中间按对数插值
# 波动(MAD)：2ms 及以下 100 分，50ms 及以上 0 分，对数插值
# 速度：20 MB/s 及以上 100 分，0.1 MB/s 及以下 0 分，对数插值

def _log_score(value: float, good: float, bad: float) -> float:
    if good < bad:  # 越小越好
        if value <= good:
            return 100.0
        if value >= bad:
            return 0.0
        return 100.0 * (math.log(bad) - math.log(value)) / (math.log(bad) - math.log(good))
    # 越大越好
    if value >= good:
        return 100.0
    if value <= bad:
        return 0.0
    return 100.0 * (math.log(value) - math.log(bad)) / (math.log(good) - math.log(bad))


@dataclass
class ScoreBreakdown:
    total: Optional[float] = None
    parts: dict = field(default_factory=dict)       # 维度 -> 0..100 原始分
    weights_used: dict = field(default_factory=dict)  # 归一化后实际权重
    missing: list = field(default_factory=list)      # 缺失维度（未参与评分）

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "parts": self.parts,
            "weights_used": self.weights_used,
            "missing": self.missing,
        }


DEFAULT_WEIGHTS = {"success": 40.0, "latency": 25.0, "jitter": 20.0, "speed": 15.0}


def compute_score(
    stats: RoundStats,
    speed: Optional[SpeedStats] = None,
    weights: Optional[dict] = None,
) -> ScoreBreakdown:
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        for k, v in weights.items():
            if k in w and v is not None and float(v) >= 0:
                w[k] = float(v)
    parts: dict[str, float] = {}
    if stats.success_rate is not None:
        parts["success"] = round(stats.success_rate * 100, 2)
    if stats.latency_median_ms is not None:
        parts["latency"] = round(_log_score(max(stats.latency_median_ms, 0.1), 30.0, 300.0), 2)
    if stats.jitter_mad_ms is not None:
        parts["jitter"] = round(_log_score(max(stats.jitter_mad_ms, 0.1), 2.0, 50.0), 2)
    if speed is not None and speed.median_mb_per_s is not None:
        parts["speed"] = round(_log_score(max(speed.median_mb_per_s, 0.01), 20.0, 0.1), 2)

    missing = [k for k in w if k not in parts]
    active_weight = sum(w[k] for k in parts)
    if not parts or active_weight <= 0:
        return ScoreBreakdown(total=None, parts=parts, weights_used={}, missing=missing)
    weights_used = {k: round(w[k] / active_weight, 4) for k in parts}
    total = round(sum(parts[k] * w[k] for k in parts) / active_weight, 2)
    return ScoreBreakdown(total=total, parts=parts, weights_used=weights_used, missing=missing)
