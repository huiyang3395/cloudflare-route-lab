"""单次探测：TCP / TLS / HTTP 三段耗时严格分离。

与原程序的区别：
- 原程序 connect_ms 含 TLS 握手，新版 tcp_ms 与 tls_ms 分开记录；
- 删除 insecure 开关：TLS 证书验证永远开启，SNI 永远是域名而非 IP；
- 下载测速正确处理 chunked 编码（原程序会把分块帧头算进字节数），
  并支持数据量上限；速度字段统一 MB/s。
"""
from __future__ import annotations

import asyncio
import contextlib
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from .metrics import mb_per_s
from .trace import parse_http_headers, parse_trace, read_http_message

USER_AGENT = "CloudflareRouteLab/1.0"
TRACE_PATH = "/cdn-cgi/trace"
CLOUDFLARE_HTTP_PORTS = {80, 8080, 8880, 2052, 2082, 2086, 2095}
CLOUDFLARE_HTTPS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Endpoint:
    port: int
    tls: bool

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"

    @property
    def key(self) -> str:
        return f"{self.port}:{self.scheme}"


def parse_endpoints(text: str, default_tls: bool = True) -> list[Endpoint]:
    normalized = (text or "").replace("，", ",").replace(";", ",").replace("；", ",").replace(" ", ",")
    tokens = [t.strip() for t in normalized.split(",") if t.strip()]
    if not tokens:
        tokens = ["443" if default_tls else "80"]
    endpoints: list[Endpoint] = []
    seen: set[tuple[int, bool]] = set()
    for token in tokens:
        if ":" in token:
            port_text, protocol = token.rsplit(":", 1)
            protocol = protocol.lower()
            if protocol in ("https", "tls"):
                tls = True
            elif protocol in ("http", "plain"):
                tls = False
            else:
                raise ValueError(f"未知端口协议：{token}")
        else:
            port_text = token
            number = int(port_text)
            if number in CLOUDFLARE_HTTP_PORTS:
                tls = False
            elif number in CLOUDFLARE_HTTPS_PORTS:
                tls = True
            else:
                tls = default_tls
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError(f"端口超出范围：{port}")
        if (port, tls) not in seen:
            seen.add((port, tls))
            endpoints.append(Endpoint(port, tls))
    if not endpoints:
        raise ValueError("没有可扫描的端口")
    return endpoints


def build_ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()  # 证书验证 + 主机名验证默认开启，不提供关闭入口
    context.set_alpn_protocols(["http/1.1"])
    return context


def _host_header(hostname: str, endpoint: Endpoint) -> str:
    default = 443 if endpoint.tls else 80
    return hostname if endpoint.port == default else f"{hostname}:{endpoint.port}"


async def open_target(
    target_ip: str,
    endpoint: Endpoint,
    ssl_context: ssl.SSLContext,
    sni: str,
    connect_timeout: float,
    handshake_timeout: float,
):
    """返回 (reader, writer, tcp_ms, tls_ms)。tls_ms 在明文端口为 None。"""
    started = time.perf_counter()
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host=target_ip, port=endpoint.port),
        timeout=connect_timeout,
    )
    tcp_ms = round((time.perf_counter() - started) * 1000, 2)
    if not endpoint.tls:
        return reader, writer, tcp_ms, None
    tls_started = time.perf_counter()
    try:
        await writer.start_tls(
            ssl_context, server_hostname=sni, ssl_handshake_timeout=handshake_timeout
        )
    except Exception:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        raise
    tls_ms = round((time.perf_counter() - tls_started) * 1000, 2)
    return reader, writer, tcp_ms, tls_ms


@dataclass
class ProbeRound:
    """一轮完整测试记录；失败也保留，error 写明失败阶段。"""
    target_ip: str
    port: int
    tls: bool
    ok: bool = False
    tcp_ok: bool = False
    tls_ok: Optional[bool] = None
    http_ok: bool = False
    tcp_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    ttfb_ms: Optional[float] = None
    total_ms: Optional[float] = None
    http_status: Optional[int] = None
    exit_ip: Optional[str] = None
    colo: str = ""
    loc: str = ""
    exit_diff: bool = False
    trace: dict = field(default_factory=dict)
    error: Optional[str] = None
    tested_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


async def request_trace(
    target_ip: str,
    endpoint: Endpoint,
    ssl_context: ssl.SSLContext,
    *,
    host: str,
    timeout: float,
    connect_timeout: float,
    baseline_ip: Optional[str] = None,
) -> ProbeRound:
    result = ProbeRound(target_ip=target_ip, port=endpoint.port, tls=endpoint.tls)
    writer = None
    started = time.perf_counter()

    async def operation() -> None:
        nonlocal writer
        reader, writer, tcp_ms, tls_ms = await open_target(
            target_ip, endpoint, ssl_context, host, connect_timeout, min(2.0, timeout)
        )
        result.tcp_ok = True
        result.tcp_ms = tcp_ms
        result.tls_ms = tls_ms
        result.tls_ok = True if endpoint.tls else None
        request = (
            f"GET {TRACE_PATH} HTTP/1.1\r\n"
            f"Host: {_host_header(host, endpoint)}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(request)
        await writer.drain()
        status, _headers, body, first_at = await read_http_message(reader, 64 * 1024)
        result.http_status = status
        result.ttfb_ms = round((first_at - started) * 1000, 2)
        result.total_ms = round((time.perf_counter() - started) * 1000, 2)
        if status != 200:
            raise ValueError(f"HTTP {status}")
        trace = parse_trace(body)
        if not trace.get("ip"):
            raise ValueError("trace 响应缺少 ip 字段")
        result.trace = trace
        result.exit_ip = trace["ip"]
        result.colo = trace.get("colo", "")
        result.loc = trace.get("loc", "")
        result.http_ok = True
        result.ok = True
        if baseline_ip is not None:
            result.exit_diff = result.exit_ip != baseline_ip

    try:
        await asyncio.wait_for(operation(), timeout=timeout)
    except Exception as exc:
        stage = "TCP" if not result.tcp_ok else ("TLS" if endpoint.tls and not result.tls_ok else "HTTP")
        result.error = f"{stage} 阶段失败：{type(exc).__name__}: {exc}"
        result.total_ms = round((time.perf_counter() - started) * 1000, 2)
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    return result


@dataclass
class TargetResult:
    target_ip: str
    ok: bool = False
    tcp_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    ttfb_ms: Optional[float] = None
    total_ms: Optional[float] = None
    http_status: Optional[int] = None
    cert_valid: Optional[bool] = None
    error: Optional[str] = None
    tested_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict:
        return dict(self.__dict__)


async def request_target(
    target_ip: str,
    endpoint: Endpoint,
    ssl_context: ssl.SSLContext,
    *,
    host: str,
    sni: str,
    path: str = "/",
    expected_status: int = 200,
    timeout: float = 5.0,
    connect_timeout: float = 2.0,
) -> TargetResult:
    """实际目标验证：连候选 IP，Host/SNI 用真实域名，证书验证开启。"""
    result = TargetResult(target_ip=target_ip)
    writer = None
    started = time.perf_counter()

    async def operation() -> None:
        nonlocal writer
        reader, writer, tcp_ms, tls_ms = await open_target(
            target_ip, endpoint, ssl_context, sni, connect_timeout, min(3.0, timeout)
        )
        result.tcp_ms, result.tls_ms = tcp_ms, tls_ms
        result.cert_valid = True if endpoint.tls else None  # 握手成功即证书链+SNI 验证通过
        safe_path = path if path.startswith("/") else "/" + path
        request = (
            f"GET {safe_path} HTTP/1.1\r\n"
            f"Host: {_host_header(host, endpoint)}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("ascii", errors="replace")
        writer.write(request)
        await writer.drain()
        status, _h, _body, first_at = await read_http_message(reader, 256 * 1024)
        result.http_status = status
        result.ttfb_ms = round((first_at - started) * 1000, 2)
        result.total_ms = round((time.perf_counter() - started) * 1000, 2)
        result.ok = status == expected_status
        if not result.ok:
            result.error = f"状态码 {status}，预期 {expected_status}"

    try:
        await asyncio.wait_for(operation(), timeout=timeout)
    except ssl.SSLCertVerificationError as exc:
        result.cert_valid = False
        result.error = f"证书验证失败：{exc}"
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        result.total_ms = round((time.perf_counter() - started) * 1000, 2)
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    return result


@dataclass
class SpeedResult:
    target_ip: str
    ok: bool = False
    speed_mb_per_s: Optional[float] = None
    received_bytes: int = 0
    elapsed_s: float = 0.0
    source_url: str = ""
    error: Optional[str] = None
    tested_at: str = field(default_factory=utc_now)

    @property
    def speed_mbps(self) -> Optional[float]:
        return None if self.speed_mb_per_s is None else round(self.speed_mb_per_s * 8, 3)

    def to_dict(self) -> dict:
        d = dict(self.__dict__)
        d["speed_mbps"] = self.speed_mbps
        return d


async def download_speed_once(
    target_ip: str,
    endpoint: Endpoint,
    ssl_context: ssl.SSLContext,
    *,
    speed_host: str,
    speed_path: str,
    duration_s: float,
    max_bytes: int,
    connect_timeout: float,
) -> SpeedResult:
    """经候选 IP 下载测速；时长与流量双上限，先到为准。"""
    result = SpeedResult(target_ip=target_ip, source_url=f"https://{speed_host}{speed_path}")
    writer = None
    try:
        reader, writer, _tcp, _tls = await asyncio.wait_for(
            open_target(target_ip, endpoint, ssl_context, speed_host,
                        connect_timeout, min(3.0, connect_timeout)),
            timeout=connect_timeout,
        )
        request = (
            f"GET {speed_path} HTTP/1.1\r\n"
            f"Host: {_host_header(speed_host, endpoint)}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(request)
        await writer.drain()
        header_blob = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=connect_timeout)
        status, headers = parse_http_headers(header_blob[:-4])
        if status != 200:
            raise ValueError(f"下载接口状态异常: HTTP {status}")

        received = 0
        started = time.perf_counter()
        deadline = started + duration_s
        chunked = "chunked" in headers.get("transfer-encoding", "").lower()

        async def read_payload() -> int:
            nonlocal received
            if chunked:
                while received < max_bytes and time.perf_counter() < deadline:
                    size_line = await reader.readline()
                    if not size_line:
                        break
                    size = int(size_line.strip().split(b";", 1)[0], 16)
                    if size == 0:
                        break
                    remaining = size
                    while remaining > 0:
                        piece = await reader.read(min(64 * 1024, remaining))
                        if not piece:
                            return received
                        received += len(piece)
                        remaining -= len(piece)
                        if received >= max_bytes:
                            return received
                    await reader.readexactly(2)
                return received
            while received < max_bytes:
                remaining_time = deadline - time.perf_counter()
                if remaining_time <= 0:
                    break
                try:
                    chunk = await asyncio.wait_for(
                        reader.read(min(64 * 1024, max_bytes - received)),
                        timeout=remaining_time,
                    )
                except asyncio.TimeoutError:
                    break
                if not chunk:
                    break
                received += len(chunk)
            return received

        await asyncio.wait_for(read_payload(), timeout=duration_s + connect_timeout)
        elapsed = max(time.perf_counter() - started, 0.001)
        if received == 0:
            raise ValueError("下载接口没有返回内容")
        result.ok = True
        result.received_bytes = received
        result.elapsed_s = round(elapsed, 3)
        result.speed_mb_per_s = round(mb_per_s(received, elapsed), 3)
    except Exception as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        if writer is not None:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    return result
