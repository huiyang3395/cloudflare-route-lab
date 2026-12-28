"""基准出口交叉验证 + Cloudflare 官方网段获取。

保留原程序的有效机制：强制 IPv4 直连、Cloudflare trace 与 5 个国内接口
交叉验证、不一致时不允许自动判定。修正原程序缺陷：基准保护复查比对的
是用户最终确认的基准 IP，而不是 Cloudflare 出口（手动改基准时不再误判）。
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import urllib.parse
from dataclasses import dataclass, field
from typing import Optional

from .probe import Endpoint, USER_AGENT, request_trace

CLOUDFLARE_IPV4_URL = "https://www.cloudflare.com/ips-v4"
TRACE_HOST = "speed.cloudflare.com"
DOMESTIC_IP_APIS = (
    ("拓扑兔", "http://myipv4.tools.top/"),
    ("3322", "https://ip.3322.net/"),
    ("DNSPod", "https://ipv4.ddnspod.com/"),
    ("花生壳", "http://ddns.oray.com/checkip"),
    ("IPIP.net", "https://myip.ipip.net/json"),
)
# 官方网段内置回退（2024 年公布版）；仅在在线获取失败时使用并明确标注来源，
# 在线获取成功时永远以官方最新列表为准。
FALLBACK_NETWORKS = (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
)
IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d.])"
)


def direct_urlopen(url: str, timeout: float, redirects: int = 3) -> bytes:
    """强制 IPv4 直连 HTTP(S)，避免查询接口返回本机 IPv6。"""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"不支持的 URL: {url}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    default_port = 443 if parsed.scheme == "https" else 80
    host_header = host if port == default_port else f"{host}:{port}"
    infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        if info[4][0] not in addresses:
            addresses.append(info[4][0])
    if not addresses:
        raise OSError(f"{host} 没有 IPv4 DNS 记录")
    errors = []
    for address in addresses:
        connection = None
        response = None
        try:
            connection = socket.create_connection((address, port), timeout=timeout)
            connection.settimeout(timeout)
            if parsed.scheme == "https":
                connection = ssl.create_default_context().wrap_socket(
                    connection, server_hostname=host
                )
            request = (
                f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\n"
                f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
                "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            connection.sendall(request)
            response = http.client.HTTPResponse(connection)
            response.begin()
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location")
                if not location or redirects <= 0:
                    raise OSError(f"HTTP {response.status} 重定向无效")
                redirect_url = urllib.parse.urljoin(url, location)
                response.close(); response = None
                connection.close(); connection = None
                return direct_urlopen(redirect_url, timeout, redirects - 1)
            if response.status >= 400:
                raise OSError(f"HTTP {response.status} {response.reason}")
            body = response.read(1024 * 1024 + 1)
            if len(body) > 1024 * 1024:
                raise ValueError("HTTP 响应超过 1 MB")
            return body
        except Exception as exc:
            errors.append(f"{address}: {type(exc).__name__}: {exc}")
        finally:
            if response is not None:
                response.close()
            if connection is not None:
                with contextlib.suppress(Exception):
                    connection.close()
    raise OSError("; ".join(errors))


def parse_public_ipv4(value: str) -> ipaddress.IPv4Address:
    address = ipaddress.ip_address(value.strip())
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"不是 IPv4：{value}")
    if not address.is_global:
        raise ValueError(f"不是公网 IPv4：{address}")
    return address


def normalize_test_host(value: str) -> str:
    host = value.strip().rstrip(".")
    if not host:
        raise ValueError("Host 不能为空")
    if "://" in host or "/" in host or ":" in host or any(c.isspace() for c in host):
        raise ValueError("只输入域名，不要包含协议、端口或路径")
    try:
        ipaddress.ip_address(host)
        raise ValueError("测试 Host 必须是托管在 Cloudflare 的域名，不能直接输入 IP")
    except ValueError as exc:
        if "必须是托管" in str(exc):
            raise
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("域名格式无效") from exc
    if len(ascii_host) > 253:
        raise ValueError("域名长度超过限制")
    label = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
    labels = ascii_host.split(".")
    if len(labels) < 2 or any(not label.fullmatch(x) for x in labels):
        raise ValueError("域名格式无效")
    return ascii_host


def parse_speed_url(value: str) -> tuple[str, str]:
    text = value.strip()
    if not text:
        raise ValueError("测速链接不能为空")
    parsed = urllib.parse.urlsplit(text)
    if parsed.scheme.lower() != "https":
        raise ValueError("测速链接必须使用 https")
    if not parsed.hostname:
        raise ValueError("测速链接缺少域名")
    if parsed.username or parsed.password or parsed.fragment:
        raise ValueError("测速链接不能包含账号、密码或片段")
    if parsed.port not in (None, 443):
        raise ValueError("测速链接目前只支持 HTTPS 443 端口")
    host = normalize_test_host(parsed.hostname)
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    return host, path


def parse_networks_text(text: str) -> list[ipaddress.IPv4Network]:
    networks, seen = [], set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        network = ipaddress.ip_network(line, strict=True)
        if network.version == 4 and str(network) not in seen:
            seen.add(str(network))
            networks.append(network)
    if not networks:
        raise RuntimeError("Cloudflare IPv4 地址列表为空")
    return networks


def fetch_cloudflare_networks(timeout: float = 15.0) -> tuple[list[ipaddress.IPv4Network], str]:
    """返回 (网段, 来源说明)。在线失败时回退内置列表并如实标注。"""
    try:
        text = direct_urlopen(CLOUDFLARE_IPV4_URL, timeout).decode("utf-8")
        return parse_networks_text(text), "Cloudflare 官方在线列表"
    except Exception as exc:
        networks = [ipaddress.IPv4Network(n) for n in FALLBACK_NETWORKS]
        return networks, f"内置回退列表（在线获取失败：{type(exc).__name__}: {exc}）"


def ranges_fingerprint(networks) -> str:
    return hashlib.sha256("\n".join(str(n) for n in networks).encode("ascii")).hexdigest()


def ip_in_networks(ip: str, networks) -> bool:
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(address in n for n in networks)


async def validate_cloudflare_host(host: str, networks) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        if info[4][0] not in addresses:
            addresses.append(info[4][0])
    if not addresses:
        raise ValueError("域名没有可用的 IPv4 DNS 记录")
    cf = [a for a in addresses if ip_in_networks(a, networks)]
    if not cf:
        raise ValueError(f"域名解析结果不在 Cloudflare 官方 IPv4 网段内: {', '.join(addresses)}")
    return cf


def query_domestic_egress(timeout: float) -> tuple[list[tuple[str, str]], list[str]]:
    def query_one(item):
        name, url = item
        try:
            body = direct_urlopen(url, timeout).decode("utf-8", errors="replace")
            match = IPV4_RE.search(body)
            if not match:
                raise ValueError(f"响应中没有 IPv4，内容: {' '.join(body[:160].split())}")
            return name, str(parse_public_ipv4(match.group(0))), None
        except Exception as exc:
            return name, None, f"{name}: {type(exc).__name__}: {exc}"

    successes, errors = [], []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(DOMESTIC_IP_APIS)) as pool:
        for name, address, error in pool.map(query_one, DOMESTIC_IP_APIS):
            if address:
                successes.append((name, address))
            elif error:
                errors.append(error)
    return successes, errors


async def get_cloudflare_egress(ssl_context, timeout: float, connect_timeout: float) -> str:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(TRACE_HOST, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        if info[4][0] not in addresses:
            addresses.append(info[4][0])
    errors = []
    for address in addresses:
        result = await request_trace(
            address, Endpoint(443, True), ssl_context,
            host=TRACE_HOST, timeout=timeout, connect_timeout=connect_timeout,
        )
        if result.ok and result.exit_ip:
            return str(parse_public_ipv4(result.exit_ip))
        errors.append(f"{address}: {result.error}")
    raise RuntimeError("无法通过 Cloudflare trace 获取本机出口 IPv4；" + "；".join(errors))


@dataclass
class BaselineEvidence:
    cloudflare_ip: Optional[str] = None
    domestic: list = field(default_factory=list)   # [(来源, ip)]
    errors: list = field(default_factory=list)

    @property
    def matching_domestic(self) -> list[str]:
        if not self.cloudflare_ip:
            return []
        return [name for name, ip in self.domestic if ip == self.cloudflare_ip]

    @property
    def consistent(self) -> bool:
        """Cloudflare 出口至少被一个国内接口印证，才允许自动判定。"""
        return bool(self.cloudflare_ip and self.matching_domestic)

    @property
    def candidates(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        if self.cloudflare_ip:
            out.append(("Cloudflare trace", self.cloudflare_ip))
        for name, ip in self.domestic:
            if all(existing != ip for _, existing in out):
                out.append((name, ip))
        return out

    def summary_lines(self) -> list[str]:
        lines = []
        if self.cloudflare_ip:
            lines.append(f"Cloudflare trace：{self.cloudflare_ip}")
        for name, ip in self.domestic:
            lines.append(f"{name}：{ip}")
        for error in self.errors:
            lines.append(f"查询失败：{error}")
        if self.consistent:
            lines.append(f"结论：Cloudflare 与 {', '.join(self.matching_domestic)} 一致，可自动确认基准。")
        else:
            lines.append("结论：各来源不一致，不能自动判定，必须由用户确认基准出口。")
        return lines

    def to_dict(self) -> dict:
        return {
            "cloudflare_ip": self.cloudflare_ip,
            "domestic": [list(x) for x in self.domestic],
            "errors": list(self.errors),
            "consistent": self.consistent,
        }


async def collect_baseline_evidence(ssl_context, timeout: float, connect_timeout: float) -> BaselineEvidence:
    cf_task = asyncio.create_task(get_cloudflare_egress(ssl_context, timeout, connect_timeout))
    domestic_task = asyncio.create_task(asyncio.to_thread(query_domestic_egress, timeout))
    evidence = BaselineEvidence()
    try:
        evidence.cloudflare_ip = await cf_task
    except Exception as exc:
        evidence.errors.append(f"Cloudflare trace: {exc}")
    domestic, errors = await domestic_task
    evidence.domestic = domestic
    evidence.errors.extend(errors)
    return evidence


class BaselineChanged(RuntimeError):
    pass


class BaselineGuard:
    """扫描期间定期复查基准出口；变化即中止，避免整批数据作废而不自知。

    比对对象是用户最终确认的基准 IP（修正原程序比对 Cloudflare 出口的缺陷）。
    """

    def __init__(self, confirmed_baseline: str, ssl_context, timeout: float,
                 connect_timeout: float, interval_s: float = 300.0):
        self.confirmed = confirmed_baseline
        self.ssl_context = ssl_context
        self.timeout = timeout
        self.connect_timeout = connect_timeout
        self.interval = interval_s
        self.error: Optional[str] = None

    async def check_once(self) -> None:
        evidence = await collect_baseline_evidence(
            self.ssl_context, self.timeout, self.connect_timeout
        )
        seen = {ip for _name, ip in evidence.candidates}
        if seen and self.confirmed not in seen:
            self.error = (
                f"检测到出口 IP 变化：基准 {self.confirmed}，"
                f"当前各来源为 {', '.join(sorted(seen))}"
            )
            raise BaselineChanged(self.error)
        # 全部来源都失败时不误杀：网络抖动不等于出口变化，下一周期再查。
