"""扫描引擎：发现候选 → 多轮复测 → ASN → 实际目标 → 测速 → 评分分级。

- 只扫描 Cloudflare 官方 IPv4 网段，不提供任意 IP 扫描入口；
- 随机抽样为默认，全量必须经调用方二次确认（confirm_full）；
- 有限并发 + 启动速率限制；暂停/停止/断点恢复均有可靠状态；
- 探测函数可注入，单元测试用 Mock，不跑真实大规模扫描。
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable, Optional

from .asn_lookup import AsnLookup, match_operator_rules
from .baseline import (
    BaselineChanged, BaselineEvidence, BaselineGuard, collect_baseline_evidence,
    fetch_cloudflare_networks, ip_in_networks, normalize_test_host, parse_public_ipv4,
    parse_speed_url, ranges_fingerprint, validate_cloudflare_host,
)
from .classifier import Thresholds, classify
from .metrics import compute_score, summarize_rounds, summarize_speed
from .probe import (
    Endpoint, ProbeRound, build_ssl_context, download_speed_once, parse_endpoints,
    request_target, request_trace, utc_now,
)
from storage.checkpoint import config_fingerprint, verify_resume


class BaselineNotConfirmed(RuntimeError):
    """基准出口不一致且用户尚未确认；携带证据供界面让用户选择。"""

    def __init__(self, evidence: BaselineEvidence):
        super().__init__("基准出口不一致，需要用户确认后才能开始自动判定")
        self.evidence = evidence


@dataclass
class ScanConfig:
    scan_mode: str = "random"           # random / full
    sample_size: int = 2000
    ports: str = "443"
    host: str = "speed.cloudflare.com"
    concurrency: int = 50
    timeout_s: float = 3.0
    connect_timeout_s: float = 1.2
    baseline_timeout_s: float = 5.0
    baseline_recheck_s: float = 300.0
    rate_limit_per_s: float = 200.0
    rounds: int = 3
    round_interval_s: float = 0.5
    speed_enabled: bool = False
    speed_url: str = "https://speedtest.fgfw.eu.org/500m"
    speed_duration_s: float = 5.0
    speed_max_mb: float = 50.0
    speed_rounds: int = 1
    speed_concurrency: int = 2
    speed_max_candidates: int = 20
    asn_enabled: bool = True
    asn_provider: str = "ipwho.is"
    operator_asn_rules: dict = field(default_factory=dict)
    target_enabled: bool = False
    target_host: str = ""
    target_sni: str = ""
    target_path: str = "/"
    target_expected_status: int = 200
    target_repeats: int = 3
    target_timeout_s: float = 5.0
    weights: dict = field(default_factory=dict)
    thresholds: dict = field(default_factory=dict)
    confirm_full: bool = False
    confirmed_baseline: Optional[str] = None  # 用户已确认的基准 IP

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d.pop("confirm_full", None)
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "ScanConfig":
        known = {k: d[k] for k in cls().__dict__ if k in d}
        return cls(**known)


def sample_indices(total: int, sample_size: int) -> list[int]:
    sample_size = min(sample_size, total)
    return sorted(random.SystemRandom().sample(range(total), sample_size))


def index_to_ip(networks, global_index: int) -> str:
    remaining = global_index
    for network in networks:
        if remaining < network.num_addresses:
            return str(ipaddress.IPv4Address(int(network.network_address) + remaining))
        remaining -= network.num_addresses
    raise IndexError(global_index)


def iter_targets(networks, endpoints, sampled: Optional[list[int]],
                 start_index: int = 0) -> Iterable[tuple[int, str, Endpoint]]:
    """按 (IP 序号 × 端点) 展开；start_index 为断点续扫的组合序号。"""
    endpoint_count = len(endpoints)
    start_ip_pos, start_ep = divmod(start_index, endpoint_count)
    if sampled is not None:
        ip_positions = range(start_ip_pos, len(sampled))
        ip_of = lambda pos: index_to_ip(networks, sampled[pos])
    else:
        total = sum(n.num_addresses for n in networks)
        ip_positions = range(start_ip_pos, total)
        ip_of = lambda pos: index_to_ip(networks, pos)
    for pos in ip_positions:
        ip = ip_of(pos)
        first_ep = start_ep if pos == start_ip_pos else 0
        for ep_index in range(first_ep, endpoint_count):
            yield pos * endpoint_count + ep_index, ip, endpoints[ep_index]


class ScanEngine:
    def __init__(self, config: ScanConfig, db, on_event: Callable[[dict], None],
                 probe_fn: Optional[Callable[..., Awaitable[ProbeRound]]] = None):
        self.config = config
        self.db = db
        self.on_event = on_event
        self.probe_fn = probe_fn  # 测试注入；None 时用真实 request_trace
        self.ssl_context = build_ssl_context()
        self._pause = asyncio.Event()
        self._pause.set()  # set=运行中
        self._stopped = False
        self.task_id: Optional[int] = None
        self.baseline_ip: Optional[str] = None
        self._rate_lock = asyncio.Lock()
        self._next_start = 0.0
        self._loop = None

    # ---- 外部控制（界面线程调用，经 loop 线程安全投递）----
    def _apply_control(self, fn) -> None:
        # 界面线程调用时投递到引擎事件循环，保证 asyncio.Event 线程安全
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(fn)
        else:
            fn()

    def pause(self) -> None:
        self._apply_control(self._pause.clear)
        if self.task_id:
            self.db.update_task(self.task_id, status="paused")
        self._emit(type="status", status="paused", message="已暂停，可继续或停止")

    def resume(self) -> None:
        self._apply_control(self._pause.set)
        if self.task_id:
            self.db.update_task(self.task_id, status="running")
        self._emit(type="status", status="running", message="继续扫描")

    def stop(self) -> None:
        self._stopped = True
        self._apply_control(self._pause.set)
        self._emit(type="status", status="stopping", message="正在停止并保存状态…")

    def _emit(self, **event) -> None:
        try:
            self.on_event(event)
        except Exception:
            pass

    async def _rate_limit(self) -> None:
        rate = self.config.rate_limit_per_s
        if rate and rate > 0:
            async with self._rate_lock:
                now = time.monotonic()
                wait = self._next_start - now
                self._next_start = max(now, self._next_start) + 1.0 / rate
            if wait > 0:
                await asyncio.sleep(wait)

    async def _probe(self, ip: str, endpoint: Endpoint) -> ProbeRound:
        if self.probe_fn is not None:
            return await self.probe_fn(ip, endpoint, self.baseline_ip)
        return await request_trace(
            ip, endpoint, self.ssl_context, host=self.config.host,
            timeout=self.config.timeout_s,
            connect_timeout=self.config.connect_timeout_s,
            baseline_ip=self.baseline_ip,
        )

    async def run(self, resume_task_id: Optional[int] = None) -> int:
        self._loop = asyncio.get_running_loop()
        cfg = self.config
        cfg.host = normalize_test_host(cfg.host)
        endpoints = parse_endpoints(cfg.ports)
        if cfg.scan_mode == "full" and not cfg.confirm_full and resume_task_id is None:
            raise ValueError("全量扫描需要二次确认")
        if cfg.rounds not in (3, 5, 10):
            cfg.rounds = 3

        self._emit(type="phase", phase="prepare", message="正在获取 Cloudflare 官方 IPv4 网段…")
        networks, networks_source = await asyncio.to_thread(fetch_cloudflare_networks)
        total_addresses = sum(n.num_addresses for n in networks)
        self._emit(type="log", message=f"官方网段 {len(networks)} 个、{total_addresses:,} 个 IPv4（{networks_source}）")

        await validate_cloudflare_host(cfg.host, networks)
        speed_host = speed_path = None
        if cfg.speed_enabled:
            speed_host, speed_path = parse_speed_url(cfg.speed_url)
            await validate_cloudflare_host(speed_host, networks)
        if cfg.target_enabled:
            if not cfg.target_host.strip():
                raise ValueError("已启用实际目标验证，但未填写目标域名")
            cfg.target_host = normalize_test_host(cfg.target_host)
            if cfg.target_sni.strip():
                cfg.target_sni = normalize_test_host(cfg.target_sni)

        # ---- 基准出口 ----
        self._emit(type="phase", phase="baseline", message="正在交叉验证基准出口…")
        evidence = await collect_baseline_evidence(
            self.ssl_context, cfg.baseline_timeout_s, cfg.connect_timeout_s
        )
        for line in evidence.summary_lines():
            self._emit(type="log", message=line)
        if cfg.confirmed_baseline:
            self.baseline_ip = str(parse_public_ipv4(cfg.confirmed_baseline))
        elif evidence.consistent:
            self.baseline_ip = evidence.cloudflare_ip
        else:
            raise BaselineNotConfirmed(evidence)
        self._emit(type="baseline", baseline_ip=self.baseline_ip,
                   evidence=evidence.to_dict(),
                   message=f"基准出口已确认：{self.baseline_ip}")

        # ---- 任务与断点 ----
        sampled: Optional[list[int]] = None
        start_index = 0
        if resume_task_id is not None:
            task = self.db.get_task(resume_task_id)
            if task is None:
                raise ValueError("要恢复的任务不存在")
            sampled = task["sample_indices"]
            fingerprint = config_fingerprint(cfg.to_dict(), ranges_fingerprint(networks), sampled)
            ok, reason = verify_resume(task, fingerprint)
            if not ok:
                raise ValueError(reason)
            self.task_id = resume_task_id
            start_index = int(task["next_index"])
            self.db.update_task(self.task_id, status="running", error=None)
            self._emit(type="log", message=f"从断点恢复：组合序号 {start_index:,}")
        else:
            if cfg.scan_mode == "random":
                sampled = sample_indices(total_addresses, cfg.sample_size)
            fingerprint = config_fingerprint(cfg.to_dict(), ranges_fingerprint(networks), sampled)
            ip_count = len(sampled) if sampled is not None else total_addresses
            self.task_id = self.db.create_task(
                scan_mode=cfg.scan_mode, config=cfg.to_dict(), fingerprint=fingerprint,
                sample_indices=sampled, baseline_ip=self.baseline_ip,
                baseline_evidence=evidence.to_dict(), networks_source=networks_source,
                total_units=ip_count * len(endpoints),
            )
        ip_count = len(sampled) if sampled is not None else total_addresses
        total_units = ip_count * len(endpoints)
        self.db.update_task(self.task_id, total_units=total_units)

        guard = BaselineGuard(self.baseline_ip, self.ssl_context,
                              cfg.baseline_timeout_s, cfg.connect_timeout_s,
                              cfg.baseline_recheck_s)
        guard_task = None
        if cfg.baseline_recheck_s and cfg.baseline_recheck_s > 0 and self.probe_fn is None:
            guard_task = asyncio.create_task(self._guard_loop(guard))

        try:
            candidates = await self._scan_phase(
                networks, endpoints, sampled, start_index, total_units, guard
            )
            if self._stopped:
                self.db.update_task(self.task_id, status="paused", phase="scan")
                self._emit(type="done", status="paused",
                           message="已停止，状态已保存，可从历史记录恢复")
                return self.task_id
            await self._verify_phase(candidates, speed_host, speed_path)
            status = "paused" if self._stopped else "completed"
            self.db.update_task(self.task_id, status=status, phase="complete",
                                candidate_count=len(candidates))
            self._emit(type="done", status=status, task_id=self.task_id,
                       candidate_count=len(candidates),
                       message=f"完成：发现并验证 {len(candidates)} 个候选")
            return self.task_id
        except BaselineChanged as exc:
            self.db.update_task(self.task_id, status="interrupted", error=str(exc))
            self._emit(type="error", message=str(exc) + "；任务已保存，请重新确认基准后恢复")
            raise
        finally:
            if guard_task is not None:
                guard_task.cancel()

    async def _guard_loop(self, guard: BaselineGuard) -> None:
        while not self._stopped:
            await asyncio.sleep(guard.interval)
            try:
                await guard.check_once()
            except BaselineChanged:
                self._stopped = True
                self._pause.set()
                self._emit(type="error", message=guard.error or "基准出口变化")
                return
            except Exception:
                continue  # 复查本身失败不误杀，下一周期再查

    async def _scan_phase(self, networks, endpoints, sampled, start_index,
                          total_units, guard) -> list[dict]:
        cfg = self.config
        self._emit(type="phase", phase="scan", message="第一阶段：基础扫描与候选发现")
        semaphore = asyncio.Semaphore(max(1, cfg.concurrency))
        stats = {"scanned": 0, "succeeded": 0, "failed": 0, "candidates": 0}
        started = time.monotonic()
        next_contiguous = start_index
        pending_done: set[int] = set()
        candidates: list[dict] = []
        # 恢复时载入已有候选，避免重复
        existing = {(c["ip"], c["port"], c["tls"]): c
                    for c in self.db.list_candidates(self.task_id)}
        candidates.extend(existing.values())
        stats["candidates"] = len(candidates)

        async def worker(index: int, ip: str, endpoint: Endpoint) -> None:
            nonlocal next_contiguous
            async with semaphore:
                if self._stopped:
                    return
                await self._pause.wait()
                if self._stopped:
                    return
                await self._rate_limit()
                result = await self._probe(ip, endpoint)
            stats["scanned"] += 1
            if result.ok:
                stats["succeeded"] += 1
            else:
                stats["failed"] += 1
            pending_done.add(index)
            while next_contiguous in pending_done:
                pending_done.discard(next_contiguous)
                next_contiguous += 1
            if result.ok and result.exit_diff:
                key = (ip, endpoint.port, endpoint.tls)
                if key not in existing:
                    candidate_id = self.db.upsert_candidate(
                        self.task_id, ip=ip, port=endpoint.port, tls=endpoint.tls,
                        host=cfg.host, discovery_exit_ip=result.exit_ip or "",
                        colo=result.colo, loc=result.loc, scanned_at=result.tested_at,
                    )
                    self.db.save_round(candidate_id, "discovery", 0, result.to_dict())
                    record = {"id": candidate_id, "ip": ip, "port": endpoint.port,
                              "tls": endpoint.tls, "host": cfg.host,
                              "discovery_exit_ip": result.exit_ip,
                              "colo": result.colo, "loc": result.loc}
                    existing[key] = record
                    candidates.append(record)
                    stats["candidates"] = len(candidates)
                    self._emit(type="candidate", candidate=record,
                               message=f"发现候选 {ip}:{endpoint.port} → 出口 {result.exit_ip}"
                                       f" colo={result.colo} loc={result.loc}")
            if stats["scanned"] % 50 == 0 or stats["scanned"] == total_units - start_index:
                elapsed = max(time.monotonic() - started, 0.001)
                done_units = start_index + stats["scanned"]
                eta = (total_units - done_units) / (stats["scanned"] / elapsed) \
                    if stats["scanned"] else None
                self.db.update_task(
                    self.task_id, next_index=next_contiguous,
                    scanned=done_units, succeeded=stats["succeeded"],
                    failed=stats["failed"], candidate_count=stats["candidates"],
                )
                self._emit(type="progress", phase="scan", total=total_units,
                           done=done_units, succeeded=stats["succeeded"],
                           failed=stats["failed"], candidates=stats["candidates"],
                           speed_per_s=round(stats["scanned"] / elapsed, 1),
                           eta_s=round(eta) if eta is not None else None)

        # 分批创建任务，避免全量扫描时一次性生成上千万协程
        batch: list[asyncio.Task] = []
        batch_size = max(cfg.concurrency * 20, 200)
        for index, ip, endpoint in iter_targets(networks, endpoints, sampled, start_index):
            if self._stopped:
                break
            batch.append(asyncio.create_task(worker(index, ip, endpoint)))
            if len(batch) >= batch_size:
                await asyncio.gather(*batch)
                batch = []
                if guard.error:
                    raise BaselineChanged(guard.error)
        if batch:
            await asyncio.gather(*batch)
        if guard.error:
            raise BaselineChanged(guard.error)
        self.db.update_task(
            self.task_id, next_index=next_contiguous,
            scanned=start_index + stats["scanned"], succeeded=stats["succeeded"],
            failed=stats["failed"], candidate_count=stats["candidates"],
            phase="verify",
        )
        self._emit(type="progress", phase="scan", total=total_units,
                   done=start_index + stats["scanned"], succeeded=stats["succeeded"],
                   failed=stats["failed"], candidates=stats["candidates"],
                   speed_per_s=None, eta_s=0)
        return candidates

    async def _verify_phase(self, candidates: list[dict], speed_host, speed_path) -> None:
        cfg = self.config
        if not candidates:
            self._emit(type="log", message="未发现出口差异候选。可增大随机数量或换时段重试。")
            return
        self._emit(type="phase", phase="verify",
                   message=f"第二阶段：对 {len(candidates)} 个候选做 {cfg.rounds} 轮复测与验证")
        asn_lookup = AsnLookup(cfg.asn_provider, cache=self.db) if cfg.asn_enabled else None
        baseline_asn = None
        if asn_lookup is not None and self.baseline_ip:
            baseline_asn = await asn_lookup.lookup(self.baseline_ip)
            self._emit(type="log",
                       message=f"基准出口 ASN：{baseline_asn.label()}（仅背景线索）")
        thresholds = Thresholds.from_dict(cfg.thresholds)
        speed_budget = cfg.speed_max_candidates

        for position, candidate in enumerate(candidates, 1):
            if self._stopped:
                break
            await self._pause.wait()
            endpoint = Endpoint(candidate["port"], candidate["tls"])
            rounds: list[dict] = []
            for round_no in range(1, cfg.rounds + 1):
                if round_no > 1 and cfg.round_interval_s > 0:
                    await asyncio.sleep(cfg.round_interval_s)
                result = await self._probe(candidate["ip"], endpoint)
                rounds.append(result.to_dict())
                self.db.save_round(candidate["id"], "retest", round_no, result.to_dict())
            stats = summarize_rounds(rounds)
            colo = next((r["colo"] for r in rounds if r.get("colo")), candidate.get("colo", ""))
            loc = next((r["loc"] for r in rounds if r.get("loc")), candidate.get("loc", ""))

            asn_dict, asn_ok = None, None
            if asn_lookup is not None:
                info = await asn_lookup.lookup(candidate["ip"])
                asn_dict = info.to_dict()
                operator = match_operator_rules(info, cfg.operator_asn_rules)
                if operator:
                    asn_dict["operator_rule_match"] = operator
                asn_ok = info.ok

            target_dict, target_passed = None, None
            if cfg.target_enabled:
                target_results = []
                for run_no in range(1, cfg.target_repeats + 1):
                    tr = await request_target(
                        candidate["ip"], endpoint, self.ssl_context,
                        host=cfg.target_host, sni=cfg.target_sni or cfg.target_host,
                        path=cfg.target_path,
                        expected_status=cfg.target_expected_status,
                        timeout=cfg.target_timeout_s,
                        connect_timeout=cfg.connect_timeout_s,
                    )
                    target_results.append(tr)
                    self.db.save_target_run(candidate["id"], run_no, tr.to_dict())
                passes = sum(1 for t in target_results if t.ok)
                target_passed = passes == len(target_results)
                target_dict = {
                    "host": cfg.target_host, "sni": cfg.target_sni or cfg.target_host,
                    "path": cfg.target_path, "repeats": len(target_results),
                    "passes": passes, "passed": target_passed,
                    "runs": [t.to_dict() for t in target_results],
                }

            speed_stats = summarize_speed([])
            if cfg.speed_enabled and speed_host and position <= speed_budget:
                speeds: list[Optional[float]] = []
                for run_no in range(1, cfg.speed_rounds + 1):
                    sr = await download_speed_once(
                        candidate["ip"], endpoint, self.ssl_context,
                        speed_host=speed_host, speed_path=speed_path,
                        duration_s=cfg.speed_duration_s,
                        max_bytes=int(cfg.speed_max_mb * 1_000_000),
                        connect_timeout=max(cfg.connect_timeout_s, 3.0),
                    )
                    speeds.append(sr.speed_mb_per_s if sr.ok else None)
                    self.db.save_speed_run(candidate["id"], run_no, sr.to_dict())
                speed_stats = summarize_speed(speeds)
            elif cfg.speed_enabled and position > speed_budget:
                self._emit(type="log",
                           message=f"{candidate['ip']} 超出测速数量上限（{speed_budget}），跳过测速以控制流量")

            score = compute_score(stats, speed_stats, cfg.weights)
            classification = classify(
                stats, speed=speed_stats, speed_enabled=cfg.speed_enabled,
                target_passed=target_passed, target_enabled=cfg.target_enabled,
                asn_ok=asn_ok, thresholds=thresholds,
            )
            self.db.update_candidate_result(
                candidate["id"], tier=classification.tier, basis=classification.basis,
                stats=stats.to_dict(), speed_stats=speed_stats.to_dict(),
                score=score.total, score_detail=score.to_dict(),
                asn=asn_dict, target=target_dict, colo=colo, loc=loc,
            )
            self._emit(type="verified", candidate_id=candidate["id"],
                       ip=candidate["ip"], tier=classification.tier,
                       score=score.total, done=position, total=len(candidates),
                       message=f"{candidate['ip']} → {classification.tier}"
                               f"（评分 {score.total if score.total is not None else '—'}）")
