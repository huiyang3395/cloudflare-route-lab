"""ASN 网络归属查询：独立服务模块，可更换数据源，失败不拖垮扫描。

明确边界：ASN 只提供归属与路由背景线索，不能单独证明某 IP 是某运营商
特殊线路；候选目标 IP 的 ASN（通常是 Cloudflare）更不等于用户运营商 ASN。
默认不硬编码任何无法验证的运营商 ASN 名单，识别规则由用户自行维护。
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Optional

from .baseline import direct_urlopen
from .probe import utc_now


@dataclass
class AsnInfo:
    ip: str
    asn: Optional[int] = None
    org: str = ""
    isp: str = ""
    country: str = ""
    source: str = ""
    queried_at: str = field(default_factory=utc_now)
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.asn is not None

    def label(self) -> str:
        if not self.ok:
            return f"查询失败（{self.error or '无数据'}）"
        parts = [f"AS{self.asn}"]
        if self.org:
            parts.append(self.org)
        if self.country:
            parts.append(self.country)
        return " ".join(parts) + f"（来源 {self.source}）"

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def parse_ipwhois(ip: str, payload: dict) -> AsnInfo:
    if not payload.get("success", True):
        return AsnInfo(ip=ip, source="ipwho.is", error=str(payload.get("message", "查询失败")))
    conn = payload.get("connection") or {}
    asn = conn.get("asn")
    return AsnInfo(
        ip=ip,
        asn=int(asn) if asn is not None else None,
        org=str(conn.get("org") or ""),
        isp=str(conn.get("isp") or ""),
        country=str(payload.get("country_code") or ""),
        source="ipwho.is",
    )


def parse_ipapi(ip: str, payload: dict) -> AsnInfo:
    if payload.get("status") != "success":
        return AsnInfo(ip=ip, source="ip-api.com", error=str(payload.get("message", "查询失败")))
    as_field = str(payload.get("as") or "")  # 形如 "AS13335 Cloudflare, Inc."
    asn = None
    org = str(payload.get("org") or "")
    if as_field.upper().startswith("AS"):
        digits = ""
        for ch in as_field[2:]:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits:
            asn = int(digits)
        if not org:
            org = as_field[2 + len(digits):].strip()
    return AsnInfo(
        ip=ip, asn=asn, org=org, isp=str(payload.get("isp") or ""),
        country=str(payload.get("countryCode") or ""), source="ip-api.com",
    )


PROVIDERS = {
    "ipwho.is": ("https://ipwho.is/{ip}", parse_ipwhois),
    "ip-api.com": ("http://ip-api.com/json/{ip}?fields=status,message,countryCode,isp,org,as", parse_ipapi),
}


class AsnLookup:
    """带内存缓存的 ASN 查询；数据库缓存由 storage 层负责。"""

    def __init__(self, provider: str = "ipwho.is", timeout: float = 6.0, cache=None):
        if provider not in PROVIDERS:
            provider = "ipwho.is"
        self.provider = provider
        self.timeout = timeout
        self.cache = cache  # 可选：具备 get_asn(ip)/put_asn(info) 的对象
        self._memory: dict[str, AsnInfo] = {}

    def lookup_sync(self, ip: str) -> AsnInfo:
        if ip in self._memory:
            return self._memory[ip]
        if self.cache is not None:
            cached = self.cache.get_asn(ip)
            if cached is not None:
                self._memory[ip] = cached
                return cached
        url_template, parser = PROVIDERS[self.provider]
        try:
            body = direct_urlopen(url_template.format(ip=ip), self.timeout)
            info = parser(ip, json.loads(body.decode("utf-8", errors="replace")))
        except Exception as exc:
            info = AsnInfo(ip=ip, source=self.provider,
                           error=f"{type(exc).__name__}: {exc}")
        self._memory[ip] = info
        if info.ok and self.cache is not None:
            self.cache.put_asn(info)
        return info

    async def lookup(self, ip: str) -> AsnInfo:
        return await asyncio.to_thread(self.lookup_sync, ip)


def match_operator_rules(info: AsnInfo, rules: dict) -> Optional[str]:
    """用户自维护规则：{"运营商名": [ASN, ...]}，命中返回运营商名。

    仅作提示，界面必须标注“按用户自维护规则匹配”，不得显示为确定结论。
    """
    if not info.ok or not rules:
        return None
    for name, asns in rules.items():
        try:
            if info.asn in [int(a) for a in asns]:
                return str(name)
        except (TypeError, ValueError):
            continue
    return None


def traceroute(ip: str, max_hops: int = 20, timeout_s: float = 30.0) -> list[str]:
    """可选路由追踪。节点无响应如实显示，不据此判定线路异常。"""
    if sys.platform.startswith("win"):
        command = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", ip]
    else:
        command = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", ip]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout_s,
            errors="replace",
        )
        lines = [ln.rstrip() for ln in completed.stdout.splitlines() if ln.strip()]
        return lines or ["未获取到路由数据"]
    except FileNotFoundError:
        return ["系统未提供路由追踪工具，未获取到数据"]
    except subprocess.TimeoutExpired:
        return ["路由追踪超时，未获取到完整数据"]
    except Exception as exc:
        return [f"路由追踪失败：{type(exc).__name__}: {exc}"]
