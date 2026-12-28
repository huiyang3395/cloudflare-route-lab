"""本地真实 HTTP 服务器集成测试：验证 Trace 探测、chunked 下载测速、
实际目标验证的真实网络代码路径（不依赖外网）。"""
import asyncio
import unittest

from core.probe import (
    Endpoint, build_ssl_context, download_speed_once, request_target, request_trace,
)

TRACE_BODY = b"fl=1\nip=5.6.7.8\ncolo=HKG\nloc=HK\nhttp=http/1.1\ntls=TLSv1.3\n"


async def handle(reader, writer):
    try:
        request = await reader.readuntil(b"\r\n\r\n")
        path = request.split(b" ")[1].decode()
        if path == "/cdn-cgi/trace":
            body = TRACE_BODY
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                         b"Content-Length: " + str(len(body)).encode() +
                         b"\r\nConnection: close\r\n\r\n" + body)
        elif path == "/download":
            # chunked 编码：验证测速只统计载荷、不算分块帧头
            writer.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                         b"Connection: close\r\n\r\n")
            chunk = b"x" * 65536
            for _ in range(16):  # 共 1 MiB 载荷
                writer.write(b"10000\r\n" + chunk + b"\r\n")
            writer.write(b"0\r\n\r\n")
        else:
            body = b"hello"
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                         b"Connection: close\r\n\r\n" + body)
        await writer.drain()
    finally:
        writer.close()


class TestLocalServer(unittest.TestCase):
    def test_probe_speed_target(self):
        async def scenario():
            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            endpoint = Endpoint(port, False)
            ctx = build_ssl_context()
            try:
                trace = await request_trace(
                    "127.0.0.1", endpoint, ctx, host="speed.cloudflare.com",
                    timeout=5, connect_timeout=2, baseline_ip="1.2.3.4")
                speed = await download_speed_once(
                    "127.0.0.1", endpoint, ctx, speed_host="speedtest.example.com",
                    speed_path="/download", duration_s=5,
                    max_bytes=10_000_000, connect_timeout=2)
                target = await request_target(
                    "127.0.0.1", endpoint, ctx, host="example.com",
                    sni="example.com", path="/", expected_status=200,
                    timeout=5, connect_timeout=2)
                return trace, speed, target
            finally:
                server.close()
                await server.wait_closed()

        trace, speed, target = asyncio.run(scenario())
        self.assertTrue(trace.ok, trace.error)
        self.assertEqual(trace.exit_ip, "5.6.7.8")
        self.assertTrue(trace.exit_diff)
        self.assertIsNotNone(trace.tcp_ms)
        self.assertIsNone(trace.tls_ms)  # 明文端口无 TLS 耗时，不混算
        self.assertTrue(speed.ok, speed.error)
        self.assertEqual(speed.received_bytes, 16 * 65536)  # 只算载荷
        self.assertGreater(speed.speed_mb_per_s, 0)
        self.assertTrue(target.ok, target.error)
        self.assertEqual(target.http_status, 200)


if __name__ == "__main__":
    unittest.main()
