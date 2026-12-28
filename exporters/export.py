"""导出系统：CSV（新版+旧版兼容）/ JSON / TXT / 连接参数复制。

边界：IP+端口+Host+SNI 只是连接参数，不是完整代理配置。生成 Mihomo/Clash
配置必须由用户提供协议与认证参数，本模块绝不编造 UUID/密码。
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

NEW_CSV_FIELDS = [
    "IP地址", "端口", "访问协议", "Host", "SNI",
    "TCP延迟中位数(ms)", "延迟波动MAD(ms)", "TLS握手(ms)", "TTFB(ms)",
    "连接成功率(%)", "下载速度中位数(MB/s)", "下载速度中位数(Mbps)",
    "出口IP", "数据中心Colo", "出口国家代码",
    "ASN", "网络组织", "分类", "综合评分",
    "实际目标验证", "扫描时间",
]

# 原程序 CSV 字段，保持兼容
LEGACY_CSV_FIELDS = (
    "候选IP", "端口", "TLS开关", "Cloudflare数据中心", "出口国家代码",
    "网络延迟(ms)", "下载速度(MB/s)", "出站IP", "出站IP类型", "访问协议",
    "HTTP版本", "TLS版本", "Host", "扫描时间",
)


def _fmt(value, digits=1):
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return value


def candidate_row(c: dict) -> dict:
    stats = c.get("stats") or {}
    speed = c.get("speed_stats") or {}
    asn = c.get("asn") or {}
    target = c.get("target")
    if target is None:
        target_text = "未验证"
    else:
        target_text = "通过" if target.get("passed") else "未通过"
    rate = stats.get("success_rate")
    return {
        "IP地址": c["ip"],
        "端口": c["port"],
        "访问协议": "https" if c["tls"] else "http",
        "Host": c["host"],
        "SNI": c["host"] if c["tls"] else "",
        "TCP延迟中位数(ms)": _fmt(stats.get("latency_median_ms")),
        "延迟波动MAD(ms)": _fmt(stats.get("jitter_mad_ms")),
        "TLS握手(ms)": _fmt(stats.get("tls_median_ms")),
        "TTFB(ms)": _fmt(stats.get("ttfb_median_ms")),
        "连接成功率(%)": "" if rate is None else f"{rate * 100:.0f}",
        "下载速度中位数(MB/s)": _fmt(speed.get("median_mb_per_s"), 2),
        "下载速度中位数(Mbps)": _fmt(speed.get("median_mbps"), 1),
        "出口IP": c.get("discovery_exit_ip") or "",
        "数据中心Colo": c.get("colo") or "",
        "出口国家代码": c.get("loc") or "",
        "ASN": f"AS{asn['asn']}" if asn.get("asn") else "",
        "网络组织": asn.get("org") or "",
        "分类": c.get("tier") or "",
        "综合评分": _fmt(c.get("score"), 1),
        "实际目标验证": target_text,
        "扫描时间": c.get("scanned_at") or "",
    }


def legacy_row(c: dict) -> dict:
    stats = c.get("stats") or {}
    speed = c.get("speed_stats") or {}
    return {
        "候选IP": c["ip"],
        "端口": c["port"],
        "TLS开关": "开启" if c["tls"] else "关闭",
        "Cloudflare数据中心": c.get("colo") or "",
        "出口国家代码": c.get("loc") or "",
        "网络延迟(ms)": _fmt(stats.get("latency_median_ms"), 2),
        "下载速度(MB/s)": _fmt(speed.get("median_mb_per_s"), 3),
        "出站IP": c.get("discovery_exit_ip") or "",
        "出站IP类型": "IPv4",
        "访问协议": "https" if c["tls"] else "http",
        "HTTP版本": "",
        "TLS版本": "",
        "Host": c["host"],
        "扫描时间": c.get("scanned_at") or "",
    }


def _write_csv(path: Path, fields, rows) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fields), extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    tmp.replace(path)
    return path


def export_csv(candidates: list[dict], path: Path, legacy: bool = False) -> Path:
    if legacy:
        return _write_csv(path, LEGACY_CSV_FIELDS, [legacy_row(c) for c in candidates])
    return _write_csv(path, NEW_CSV_FIELDS, [candidate_row(c) for c in candidates])


def export_json(candidates: list[dict], path: Path, task: dict | None = None) -> Path:
    payload = {
        "exported_by": "Cloudflare Route Lab",
        "task": None if task is None else {
            "id": task.get("id"), "created_at": task.get("created_at"),
            "scan_mode": task.get("scan_mode"), "baseline_ip": task.get("baseline_ip"),
            "config": task.get("config"),
        },
        "candidates": candidates,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)
    return path


def connection_params_text(c: dict) -> str:
    stats = c.get("stats") or {}
    speed = c.get("speed_stats") or {}
    rate = stats.get("success_rate")
    lines = [
        f"IP: {c['ip']}",
        f"PORT: {c['port']}",
        f"PROTOCOL: {'https' if c['tls'] else 'http'}",
        f"HOST: {c['host']}",
        f"SNI: {c['host'] if c['tls'] else ''}",
        f"LATENCY_MEDIAN_MS: {_fmt(stats.get('latency_median_ms'))}",
        f"JITTER_MAD_MS: {_fmt(stats.get('jitter_mad_ms'))}",
        f"SPEED_MB_PER_S: {_fmt(speed.get('median_mb_per_s'), 2)}",
        f"SUCCESS_RATE: {'' if rate is None else f'{rate * 100:.0f}%'}",
        f"TIER: {c.get('tier') or ''}",
        f"SCORE: {_fmt(c.get('score'), 1)}",
    ]
    return "\n".join(lines)


def export_txt(candidates: list[dict], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    blocks = [connection_params_text(c) for c in candidates]
    header = ("Cloudflare 线路实验室导出\n"
              "说明：以下为连接参数（IP/端口/Host/SNI），不是完整代理协议配置。\n")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(header + "\n" + "\n\n".join(blocks) + "\n", encoding="utf-8")
    tmp.replace(path)
    return path


def mihomo_snippet(c: dict, *, protocol: str, uuid: str = "", password: str = "",
                   ws_path: str = "", server_name: str = "") -> str:
    """生成 Mihomo 节点片段。协议与认证参数必须由用户提供，缺失即报错。"""
    protocol = (protocol or "").strip().lower()
    if protocol not in ("vless", "vmess", "trojan"):
        raise ValueError("请先选择协议（vless/vmess/trojan）")
    if protocol in ("vless", "vmess") and not uuid.strip():
        raise ValueError(f"{protocol} 需要用户提供 UUID，软件不会编造")
    if protocol == "trojan" and not password.strip():
        raise ValueError("trojan 需要用户提供密码，软件不会编造")
    name = f"CF-{c['ip']}-{c['port']}"
    sni = server_name or c["host"]
    lines = [
        f"  - name: {name}",
        f"    type: {protocol}",
        f"    server: {c['ip']}",
        f"    port: {c['port']}",
    ]
    if protocol in ("vless", "vmess"):
        lines.append(f"    uuid: {uuid.strip()}")
    if protocol == "vmess":
        lines.append("    alterId: 0")
        lines.append("    cipher: auto")
    if protocol == "trojan":
        lines.append(f"    password: {password.strip()}")
    lines += [
        "    tls: true",
        f"    servername: {sni}",
        "    network: ws",
        "    ws-opts:",
        f"      path: {ws_path or '/'}",
        "      headers:",
        f"        Host: {c['host']}",
    ]
    return "\n".join(lines) + "\n"
