"""HTTP 响应与 Cloudflare /cdn-cgi/trace 解析（源自原程序，行为保持一致）。"""
from __future__ import annotations

import asyncio
import time
from typing import Dict, Tuple

IGNORED_TRACE_FIELDS = {"uag", "fl", "sliver", "ts"}


def parse_http_headers(header_blob: bytes) -> Tuple[int, Dict[str, str]]:
    lines = header_blob.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ValueError(f"无效 HTTP 状态行: {lines[0]!r}")
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return int(parts[1]), headers


def decode_chunked(data: bytes) -> bytes:
    output = bytearray()
    position = 0
    while True:
        line_end = data.find(b"\r\n", position)
        if line_end < 0:
            raise ValueError("不完整的 chunk 长度")
        size = int(data[position:line_end].split(b";", 1)[0], 16)
        position = line_end + 2
        if size == 0:
            return bytes(output)
        chunk_end = position + size
        if chunk_end + 2 > len(data):
            raise ValueError("不完整的 chunk 数据")
        output.extend(data[position:chunk_end])
        position = chunk_end + 2


def parse_trace(body: bytes) -> Dict[str, str]:
    trace: Dict[str, str] = {}
    for line in body.decode("utf-8", errors="replace").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            key = key.strip()
            if key and key not in IGNORED_TRACE_FIELDS:
                trace[key] = value.strip()
    return trace


async def _read_chunked(reader: asyncio.StreamReader, max_body: int) -> bytes:
    output = bytearray()
    while True:
        size_line = await reader.readline()
        if not size_line:
            raise ValueError("chunked 响应提前结束")
        size = int(size_line.strip().split(b";", 1)[0], 16)
        if size == 0:
            while True:
                trailer = await reader.readline()
                if trailer in (b"\r\n", b"\n", b""):
                    return bytes(output)
        if len(output) + size > max_body:
            raise ValueError("HTTP 正文超过允许大小")
        output.extend(await reader.readexactly(size))
        if await reader.readexactly(2) != b"\r\n":
            raise ValueError("chunked 响应格式错误")


async def read_http_message(
    reader: asyncio.StreamReader, max_body: int, idle_timeout: float = 0.3
) -> Tuple[int, Dict[str, str], bytes, float]:
    """返回 (status, headers, body, 首字节时刻 perf_counter)。"""
    first = await reader.readexactly(1)
    first_at = time.perf_counter()
    tail = await reader.readuntil(b"\r\n\r\n")
    status, headers = parse_http_headers(first + tail[:-4])
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = await _read_chunked(reader, max_body)
    elif headers.get("content-length") is not None:
        length = int(headers["content-length"])
        if length < 0 or length > max_body:
            raise ValueError("HTTP Content-Length 超过允许大小")
        body = await reader.readexactly(length)
    else:
        chunks, size = [], 0
        while size < max_body:
            try:
                chunk = await asyncio.wait_for(
                    reader.read(min(8192, max_body - size)), timeout=idle_timeout
                )
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        body = b"".join(chunks)
    return status, headers, body, first_at
