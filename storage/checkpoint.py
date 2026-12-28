"""断点恢复核验：配置指纹一致才允许续扫，杜绝拼接不同配置的数据。"""
from __future__ import annotations

import hashlib
import json


def config_fingerprint(config: dict, networks_fingerprint: str,
                       sample_indices) -> str:
    """指纹覆盖：网段、端口、Host、扫描模式、随机样本、复测轮数。

    并发/超时等不影响数据可比性的参数不入指纹，恢复时可调整。
    """
    relevant = {
        "networks": networks_fingerprint,
        "scan_mode": config.get("scan_mode"),
        "ports": config.get("ports"),
        "host": config.get("host"),
        "rounds": config.get("rounds"),
        "sample": sample_indices,
    }
    blob = json.dumps(relevant, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def verify_resume(task: dict, current_fingerprint: str) -> tuple[bool, str]:
    if task.get("fingerprint") != current_fingerprint:
        return False, ("任务配置与当前不一致（网段/端口/Host/样本/轮数有变化），"
                       "不能拼接数据，请重新扫描。")
    if task.get("status") == "completed":
        return False, "该任务已完成，无需恢复。"
    return True, "配置一致，可以恢复。"
