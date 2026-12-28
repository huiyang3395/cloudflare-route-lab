"""应用设置：保守默认值，JSON 持久化，升级不覆盖用户数据。

数据目录：打包运行时用 %LOCALAPPDATA%\\CloudflareRouteLab（Windows），
开发运行时用项目 data/。数据库与设置都放这里，程序升级不触碰。
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from core.classifier import Thresholds
from core.metrics import DEFAULT_WEIGHTS

APP_NAME = "Cloudflare 线路实验室"
APP_NAME_EN = "Cloudflare Route Lab"
VERSION = "1.0.0"


def data_dir() -> Path:
    override = os.environ.get("CF_ROUTE_LAB_DATA")
    if override:
        path = Path(override)
    elif getattr(sys, "frozen", False):
        if sys.platform.startswith("win"):
            base = Path(os.environ.get("LOCALAPPDATA", Path.home()))
        else:
            base = Path.home() / ".local" / "share"
        path = base / "CloudflareRouteLab"
    else:
        path = Path(__file__).resolve().parent.parent / "data"
    path.mkdir(parents=True, exist_ok=True)
    (path / "logs").mkdir(exist_ok=True)
    return path


def resource_path(relative: str) -> Path:
    """PyInstaller 打包后资源在 sys._MEIPASS，开发时在项目根。"""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / relative


@dataclass
class Settings:
    # 扫描（保守默认：原程序一键 20000/并发100 对普通用户过激）
    sample_size: int = 2000
    concurrency: int = 50
    ports: str = "443"
    host: str = "speed.cloudflare.com"
    timeout_s: float = 3.0
    connect_timeout_s: float = 1.2
    baseline_timeout_s: float = 5.0
    baseline_recheck_s: float = 300.0
    rate_limit_per_s: float = 200.0  # 探测启动速率上限，0=不限
    # 多轮复测
    rounds: int = 3
    round_interval_s: float = 0.5
    # 下载测速（默认关：先验证候选，再由用户决定是否消耗流量）
    speed_enabled: bool = False
    speed_url: str = "https://speedtest.fgfw.eu.org/500m"
    speed_duration_s: float = 5.0
    speed_max_mb: float = 50.0
    speed_rounds: int = 1
    speed_concurrency: int = 2
    speed_max_candidates: int = 20
    # ASN
    asn_enabled: bool = True
    asn_provider: str = "ipwho.is"
    operator_asn_rules: dict = field(default_factory=dict)  # 用户自维护
    # 实际目标验证
    target_enabled: bool = False
    target_host: str = ""
    target_sni: str = ""       # 空=用 target_host
    target_path: str = "/"
    target_expected_status: int = 200
    target_repeats: int = 3
    target_timeout_s: float = 5.0
    # 评分与分类
    weights: dict = field(default_factory=lambda: dict(DEFAULT_WEIGHTS))
    thresholds: dict = field(default_factory=lambda: Thresholds().to_dict())
    # 界面
    advanced_mode: bool = False
    export_dir: str = ""

    def thresholds_obj(self) -> Thresholds:
        return Thresholds.from_dict(self.thresholds)

    def to_dict(self) -> dict:
        return dict(self.__dict__)

    @classmethod
    def from_dict(cls, data: dict) -> "Settings":
        known = {k: data[k] for k in cls().__dict__ if k in data}
        settings = cls(**known)
        settings.rounds = settings.rounds if settings.rounds in (3, 5, 10) else 3
        settings.concurrency = max(1, min(int(settings.concurrency), 500))
        settings.sample_size = max(1, int(settings.sample_size))
        return settings

    @classmethod
    def load(cls) -> "Settings":
        path = data_dir() / "settings.json"
        try:
            return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return cls()

    def save(self) -> Path:
        path = data_dir() / "settings.json"
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2),
                       encoding="utf-8")
        tmp.replace(path)
        return path
