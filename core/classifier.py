"""三层线路分类：普通候选 / 疑似特殊线路 / 稳定优选线路。

铁律：
- 出口 IP 不同只说明“发现差异”，不等于优质，更不等于已确认某运营商特殊线路；
- 每一级都必须给出可核查的依据列表，数值来自真实测试；
- 用户未启用性能门槛时不授予“稳定优选”，只做相对排名。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .metrics import RoundStats, SpeedStats

TIER_CANDIDATE = "普通候选"
TIER_SUSPECTED = "疑似特殊线路"
TIER_STABLE = "稳定优选线路"


@dataclass
class Thresholds:
    enabled: bool = True
    suspected_min_success_rate: float = 0.8
    stable_min_success_rate: float = 1.0
    stable_max_latency_median_ms: float = 150.0
    stable_max_jitter_mad_ms: float = 30.0
    stable_min_speed_mb_per_s: float = 1.0

    def to_dict(self) -> dict:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "Thresholds":
        if not d:
            return cls()
        known = {k: d[k] for k in cls().__dict__ if k in d}
        return cls(**known)


@dataclass
class Classification:
    tier: str
    basis: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"tier": self.tier, "basis": list(self.basis)}


def classify(
    stats: RoundStats,
    *,
    speed: Optional[SpeedStats] = None,
    speed_enabled: bool = False,
    target_passed: Optional[bool] = None,   # None = 未做实际目标验证
    target_enabled: bool = False,
    asn_ok: Optional[bool] = None,          # None = 未查询
    thresholds: Optional[Thresholds] = None,
) -> Classification:
    th = thresholds or Thresholds()
    basis: list[str] = []

    if stats.total_rounds == 0:
        return Classification(TIER_CANDIDATE, ["初步扫描发现出口差异，尚未复测"])
    basis.append(
        f"{stats.total_rounds} 轮复测中 {stats.diff_exit_rounds} 轮出口与基准不同"
    )
    if stats.success_rate is not None:
        basis.append(f"连接成功率 {stats.success_rate * 100:.0f}%"
                     f"（{stats.success_rounds}/{stats.total_rounds}）")
    if stats.latency_median_ms is not None:
        basis.append(f"TCP 延迟中位数 {stats.latency_median_ms:.1f}ms"
                     f"（{stats.latency_min_ms:.1f}–{stats.latency_max_ms:.1f}ms）")
    if stats.jitter_mad_ms is not None:
        basis.append(f"延迟波动 MAD {stats.jitter_mad_ms:.1f}ms")
    if speed is not None and speed.median_mb_per_s is not None:
        basis.append(f"下载速度中位数 {speed.median_mb_per_s:.2f} MB/s"
                     f"（{speed.median_mbps:.1f} Mbps）")
    if asn_ok is True:
        basis.append("ASN 归属查询成功（仅作背景线索，不单独证明特殊线路）")
    elif asn_ok is False:
        basis.append("ASN 查询失败，不影响其他结论")
    if target_enabled:
        basis.append("实际目标验证通过" if target_passed else "实际目标验证未通过")

    if not stats.data_sufficient:
        basis.append("有效数据不足，暂不升级分类")
        return Classification(TIER_CANDIDATE, basis)

    # 疑似特殊线路：持续差异 + 成功率达标 + 一致性
    persistent_diff = (
        stats.success_rounds > 0
        and stats.diff_exit_rounds == stats.success_rounds
    )
    suspected = (
        persistent_diff
        and stats.success_rate is not None
        and stats.success_rate >= th.suspected_min_success_rate
    )
    if not suspected:
        if not persistent_diff:
            basis.append("出口差异不持续，未达到疑似特殊线路标准")
        return Classification(TIER_CANDIDATE, basis)

    # 稳定优选：必须有用户门槛，且逐项达标
    if not th.enabled:
        basis.append("未启用性能门槛，仅提供相对排名，不授予稳定优选")
        return Classification(TIER_SUSPECTED, basis)

    stable_checks = [
        (stats.success_rate is not None
         and stats.success_rate >= th.stable_min_success_rate,
         f"成功率需 ≥{th.stable_min_success_rate * 100:.0f}%"),
        (stats.latency_median_ms is not None
         and stats.latency_median_ms <= th.stable_max_latency_median_ms,
         f"延迟中位数需 ≤{th.stable_max_latency_median_ms:g}ms"),
        (stats.jitter_mad_ms is not None
         and stats.jitter_mad_ms <= th.stable_max_jitter_mad_ms,
         f"波动 MAD 需 ≤{th.stable_max_jitter_mad_ms:g}ms"),
    ]
    if target_enabled:
        stable_checks.append((target_passed is True, "实际目标验证需通过"))
    if speed_enabled:
        stable_checks.append((
            speed is not None and speed.median_mb_per_s is not None
            and speed.median_mb_per_s >= th.stable_min_speed_mb_per_s,
            f"下载速度需 ≥{th.stable_min_speed_mb_per_s:g} MB/s",
        ))
    failed = [label for ok, label in stable_checks if not ok]
    if failed:
        basis.append("未达到稳定优选门槛：" + "；".join(failed))
        return Classification(TIER_SUSPECTED, basis)
    basis.append("全部稳定优选门槛达标")
    return Classification(TIER_STABLE, basis)
