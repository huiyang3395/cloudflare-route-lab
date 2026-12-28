"""主窗口：顶部状态栏 + 左侧导航 + 六个页面。

扫描在后台线程的 asyncio 事件循环中运行，界面更新全部经队列回到主线程，
界面永不因扫描卡死。普通用户只需选模式、点开始。
"""
from __future__ import annotations

import asyncio
import logging
import queue
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

from config.settings import APP_NAME, VERSION, Settings, data_dir, resource_path
from core.baseline import BaselineEvidence, collect_baseline_evidence, parse_public_ipv4
from core.probe import build_ssl_context
from core.scanner import BaselineNotConfirmed, ScanConfig, ScanEngine
from exporters.export import (
    connection_params_text, export_csv, export_json, export_txt, mihomo_snippet,
)
from storage.database import Database
from ui.components import card, fmt, labeled_entry

logger = logging.getLogger("route_lab")

PAGES = ["线路扫描", "候选线路", "线路排名", "历史记录", "配置导出", "软件设置"]
TIERS = ["全部", "普通候选", "疑似特殊线路", "稳定优选线路"]


class MainWindow(tk.Tk):
    def __init__(self, settings: Settings | None = None, db: Database | None = None):
        super().__init__()
        self.settings = settings or Settings.load()
        self.db = db or Database(data_dir() / "history.db")
        self.title(f"{APP_NAME} v{VERSION}")
        self.geometry("1180x760")
        self.minsize(980, 640)
        icon = resource_path("assets/app.ico")
        if icon.exists():
            try:
                self.iconbitmap(str(icon))
            except tk.TclError:
                pass
        self.events: queue.Queue = queue.Queue()
        self.engine: ScanEngine | None = None
        self.engine_thread: threading.Thread | None = None
        self.current_task_id: int | None = None
        self.candidates: list[dict] = []
        self.confirmed_baseline: str | None = None
        self._sort_key = "score"
        self._sort_reverse = True

        self._build_top_bar()
        body = ttk.Frame(self)
        body.pack(fill="both", expand=True)
        self._build_nav(body)
        self.page_host = ttk.Frame(body)
        self.page_host.pack(side="left", fill="both", expand=True)
        self.pages: dict[str, ttk.Frame] = {}
        builders = [self._build_scan_page, self._build_candidate_page,
                    self._build_ranking_page, self._build_history_page,
                    self._build_export_page, self._build_settings_page]
        for name, builder in zip(PAGES, builders):
            frame = ttk.Frame(self.page_host)
            frame.place(relwidth=1, relheight=1)
            self.pages[name] = frame
            builder(frame)
        self.show_page("线路扫描")
        self.refresh_history()
        resumable = self.db.resumable_tasks()
        if resumable:
            self.log(f"检测到 {len(resumable)} 个未完成任务，可在“历史记录”中恢复。")
        self.after(100, self._poll_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------------- 框架 ----------------
    def _build_top_bar(self) -> None:
        bar = ttk.Frame(self, padding=(10, 6))
        bar.pack(fill="x")
        ttk.Label(bar, text=f"{APP_NAME}", font=("", 14, "bold")).pack(side="left")
        ttk.Label(bar, text=f"  v{VERSION}").pack(side="left")
        self.status_var = tk.StringVar(value="状态：就绪")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left", padx=16)
        self.baseline_var = tk.StringVar(value="基准出口：未检测")
        ttk.Label(bar, textvariable=self.baseline_var).pack(side="left", padx=8)
        self.updated_var = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.updated_var, foreground="#666666").pack(side="right")

    def _build_nav(self, parent) -> None:
        nav = ttk.Frame(parent, padding=6)
        nav.pack(side="left", fill="y")
        self.nav_buttons = {}
        for name in PAGES:
            btn = ttk.Button(nav, text=name, width=14,
                             command=lambda n=name: self.show_page(n))
            btn.pack(fill="x", pady=3)
            self.nav_buttons[name] = btn
        ttk.Label(nav, text="发现候选 → 多轮复测\n→ ASN → 实际目标\n→ 评分分级 → 导出",
                  foreground="#666666", justify="left").pack(pady=16)

    def show_page(self, name: str) -> None:
        self.pages[name].tkraise()
        if name == "候选线路":
            self.refresh_candidates()
        elif name == "线路排名":
            self.refresh_ranking()
        elif name == "历史记录":
            self.refresh_history()

    def log(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{stamp}] {message}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")
        logger.info(message)

    # ---------------- 扫描页 ----------------
    def _build_scan_page(self, page) -> None:
        s = self.settings
        self.var_mode = tk.StringVar(value="random")
        self.var_sample = tk.StringVar(value=str(s.sample_size))
        self.var_ports = tk.StringVar(value=s.ports)
        self.var_host = tk.StringVar(value=s.host)
        self.var_concurrency = tk.StringVar(value=str(s.concurrency))
        self.var_timeout = tk.StringVar(value=str(s.timeout_s))
        self.var_rounds = tk.StringVar(value=str(s.rounds))
        self.var_interval = tk.StringVar(value=str(s.round_interval_s))
        self.var_speed = tk.BooleanVar(value=s.speed_enabled)
        self.var_target = tk.BooleanVar(value=s.target_enabled)
        self.var_asn = tk.BooleanVar(value=s.asn_enabled)
        self.var_advanced = tk.BooleanVar(value=s.advanced_mode)

        mode_card = card(page, "扫描范围")
        ttk.Radiobutton(mode_card, text="随机扫描（推荐）", variable=self.var_mode,
                        value="random").grid(row=0, column=0, sticky="w", padx=4)
        ttk.Radiobutton(mode_card, text="全量扫描（高级模式，耗时长，支持断点恢复）",
                        variable=self.var_mode, value="full").grid(row=0, column=1, sticky="w", padx=4)
        labeled_entry(mode_card, "随机 IP 数量", self.var_sample, 1,
                      hint="默认 2000；数量越大发现概率越高，耗时越长")

        param_card = card(page, "扫描参数")
        labeled_entry(param_card, "测试端口", self.var_ports, 0,
                      hint="如 443 或 443,8443,80；常见端口自动识别协议")
        labeled_entry(param_card, "测试 Host", self.var_host, 1,
                      hint="必须托管在 Cloudflare")
        labeled_entry(param_card, "并发数", self.var_concurrency, 2, hint="默认 50，保守")
        labeled_entry(param_card, "单项超时（秒）", self.var_timeout, 3)
        ttk.Label(param_card, text="复测轮数").grid(row=4, column=0, sticky="e", padx=4, pady=3)
        ttk.Combobox(param_card, textvariable=self.var_rounds, values=["3", "5", "10"],
                     width=16, state="readonly").grid(row=4, column=1, sticky="w", padx=4)
        ttk.Label(param_card, text="每个候选默认 3 轮", foreground="#666666").grid(
            row=4, column=2, sticky="w", padx=4)
        labeled_entry(param_card, "轮次间隔（秒）", self.var_interval, 5)
        checks = ttk.Frame(param_card)
        checks.grid(row=6, column=0, columnspan=3, sticky="w", pady=4)
        ttk.Checkbutton(checks, text="下载测速（消耗流量）", variable=self.var_speed).pack(side="left", padx=6)
        ttk.Checkbutton(checks, text="实际目标验证", variable=self.var_target).pack(side="left", padx=6)
        ttk.Checkbutton(checks, text="ASN 归属查询", variable=self.var_asn).pack(side="left", padx=6)

        action = ttk.Frame(page, padding=(10, 4))
        action.pack(fill="x")
        self.btn_baseline = ttk.Button(action, text="检测基准出口", command=self.check_baseline)
        self.btn_baseline.pack(side="left", padx=4)
        self.btn_start = ttk.Button(action, text="开始扫描", command=self.start_scan)
        self.btn_start.pack(side="left", padx=4)
        self.btn_pause = ttk.Button(action, text="暂停", command=self.pause_scan, state="disabled")
        self.btn_pause.pack(side="left", padx=4)
        self.btn_resume = ttk.Button(action, text="继续", command=self.resume_scan, state="disabled")
        self.btn_resume.pack(side="left", padx=4)
        self.btn_stop = ttk.Button(action, text="停止", command=self.stop_scan, state="disabled")
        self.btn_stop.pack(side="left", padx=4)

        progress_card = card(page, "实时进度")
        self.progress = ttk.Progressbar(progress_card, mode="determinate")
        self.progress.pack(fill="x", pady=4)
        self.progress_var = tk.StringVar(value="尚未开始")
        ttk.Label(progress_card, textvariable=self.progress_var).pack(anchor="w")
        self.phase_var = tk.StringVar(value="")
        ttk.Label(progress_card, textvariable=self.phase_var, foreground="#555555").pack(anchor="w")

        log_card = card(page, "运行日志")
        self.log_text = tk.Text(log_card, height=9, state="disabled", wrap="word")
        self.log_text.pack(fill="both", expand=True)

    def _config_from_ui(self) -> ScanConfig:
        s = self.settings
        return ScanConfig(
            scan_mode=self.var_mode.get(),
            sample_size=max(1, int(self.var_sample.get())),
            ports=self.var_ports.get().strip() or "443",
            host=self.var_host.get().strip(),
            concurrency=max(1, int(self.var_concurrency.get())),
            timeout_s=float(self.var_timeout.get()),
            connect_timeout_s=s.connect_timeout_s,
            baseline_timeout_s=s.baseline_timeout_s,
            baseline_recheck_s=s.baseline_recheck_s,
            rate_limit_per_s=s.rate_limit_per_s,
            rounds=int(self.var_rounds.get()),
            round_interval_s=float(self.var_interval.get()),
            speed_enabled=self.var_speed.get(),
            speed_url=s.speed_url, speed_duration_s=s.speed_duration_s,
            speed_max_mb=s.speed_max_mb, speed_rounds=s.speed_rounds,
            speed_concurrency=s.speed_concurrency,
            speed_max_candidates=s.speed_max_candidates,
            asn_enabled=self.var_asn.get(), asn_provider=s.asn_provider,
            operator_asn_rules=s.operator_asn_rules,
            target_enabled=self.var_target.get(), target_host=s.target_host,
            target_sni=s.target_sni, target_path=s.target_path,
            target_expected_status=s.target_expected_status,
            target_repeats=s.target_repeats, target_timeout_s=s.target_timeout_s,
            weights=s.weights, thresholds=s.thresholds,
            confirmed_baseline=self.confirmed_baseline,
        )

    def check_baseline(self) -> None:
        self.status_var.set("状态：检测基准出口中…")
        self.btn_baseline.configure(state="disabled")

        def work():
            try:
                evidence = asyncio.run(collect_baseline_evidence(
                    build_ssl_context(), self.settings.baseline_timeout_s,
                    self.settings.connect_timeout_s))
                self.events.put({"type": "baseline_evidence", "evidence": evidence})
            except Exception as exc:
                self.events.put({"type": "error", "message": f"基准检测失败：{exc}"})

        threading.Thread(target=work, daemon=True).start()

    def _handle_baseline_evidence(self, evidence: BaselineEvidence,
                                  then_start: bool = False) -> None:
        self.btn_baseline.configure(state="normal")
        for line in evidence.summary_lines():
            self.log(line)
        if evidence.consistent:
            self.confirmed_baseline = evidence.cloudflare_ip
            self.baseline_var.set(f"基准出口：{self.confirmed_baseline}（已交叉验证）")
            self.status_var.set("状态：就绪")
            if then_start:
                self.start_scan(skip_baseline_prompt=True)
            return
        choice = self._ask_baseline_choice(evidence)
        if choice:
            self.confirmed_baseline = choice
            self.baseline_var.set(f"基准出口：{choice}（用户确认）")
            self.status_var.set("状态：就绪")
            if then_start:
                self.start_scan(skip_baseline_prompt=True)
        else:
            self.status_var.set("状态：基准未确认")

    def _ask_baseline_choice(self, evidence: BaselineEvidence) -> str | None:
        dialog = tk.Toplevel(self)
        dialog.title("确认基准出口")
        dialog.transient(self)
        dialog.grab_set()
        ttk.Label(dialog, text="各来源结果不一致，不能自动判定。\n"
                               "请选择基准出口 IP，或手动输入：",
                  padding=10).pack(anchor="w")
        var = tk.StringVar(value=evidence.candidates[0][1] if evidence.candidates else "")
        for name, ip in evidence.candidates:
            ttk.Radiobutton(dialog, text=f"{name}：{ip}", variable=var, value=ip).pack(
                anchor="w", padx=16)
        manual = tk.StringVar()
        row = ttk.Frame(dialog, padding=10)
        row.pack(fill="x")
        ttk.Label(row, text="手动输入：").pack(side="left")
        ttk.Entry(row, textvariable=manual, width=20).pack(side="left")
        result: dict = {}

        def confirm():
            value = manual.get().strip() or var.get()
            try:
                result["ip"] = str(parse_public_ipv4(value))
            except ValueError as exc:
                messagebox.showerror("输入无效", str(exc), parent=dialog)
                return
            dialog.destroy()

        buttons = ttk.Frame(dialog, padding=10)
        buttons.pack()
        ttk.Button(buttons, text="确认使用", command=confirm).pack(side="left", padx=6)
        ttk.Button(buttons, text="取消", command=dialog.destroy).pack(side="left", padx=6)
        self.wait_window(dialog)
        return result.get("ip")

    def start_scan(self, resume_task_id: int | None = None,
                   skip_baseline_prompt: bool = False) -> None:
        if self.engine_thread and self.engine_thread.is_alive():
            messagebox.showinfo("正在运行", "已有扫描在运行，请先停止。")
            return
        try:
            config = self._config_from_ui()
        except ValueError as exc:
            messagebox.showerror("参数无效", f"请检查扫描参数：{exc}")
            return
        if resume_task_id is not None:
            task = self.db.get_task(resume_task_id)
            if task:
                config = ScanConfig.from_dict(task["config"])
                config.confirmed_baseline = self.confirmed_baseline
        if config.scan_mode == "full" and resume_task_id is None:
            if not messagebox.askyesno(
                    "全量扫描警告",
                    "全量扫描将遍历 Cloudflare 全部官方 IPv4（上千万地址），"
                    "耗时可能数小时，并产生大量连接。\n\n"
                    "随机扫描通常已足够。确定要全量扫描吗？"):
                return
            config.confirm_full = True
        if config.speed_enabled:
            if not messagebox.askyesno(
                    "下载测速提示",
                    f"测速会对最多 {config.speed_max_candidates} 个候选下载数据，"
                    f"每个最长 {config.speed_duration_s:g} 秒、"
                    f"上限 {config.speed_max_mb:g} MB，会消耗流量。继续吗？"):
                return
        self.engine = ScanEngine(config, self.db, self.events.put)
        self._set_running_ui(True)
        self.status_var.set("状态：扫描中")

        def work():
            try:
                task_id = asyncio.run(self.engine.run(resume_task_id=resume_task_id))
                self.events.put({"type": "engine_finished", "task_id": task_id})
            except BaselineNotConfirmed as exc:
                self.events.put({"type": "baseline_needed", "evidence": exc.evidence,
                                 "resume_task_id": resume_task_id})
            except Exception as exc:
                self.events.put({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
                self.events.put({"type": "engine_finished", "task_id": None})

        self.engine_thread = threading.Thread(target=work, daemon=True)
        self.engine_thread.start()

    def _set_running_ui(self, running: bool) -> None:
        self.btn_start.configure(state="disabled" if running else "normal")
        self.btn_pause.configure(state="normal" if running else "disabled")
        self.btn_stop.configure(state="normal" if running else "disabled")
        if not running:
            self.btn_resume.configure(state="disabled")

    def pause_scan(self) -> None:
        if self.engine:
            self.engine.pause()
            self.btn_pause.configure(state="disabled")
            self.btn_resume.configure(state="normal")
            self.status_var.set("状态：已暂停")

    def resume_scan(self) -> None:
        if self.engine:
            self.engine.resume()
            self.btn_pause.configure(state="normal")
            self.btn_resume.configure(state="disabled")
            self.status_var.set("状态：扫描中")

    def stop_scan(self) -> None:
        if self.engine:
            self.engine.stop()
            self.status_var.set("状态：停止中…")

    # ---------------- 候选页 ----------------
    def _build_candidate_page(self, page) -> None:
        toolbar = ttk.Frame(page, padding=(10, 8))
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="搜索 IP：").pack(side="left")
        self.var_search = tk.StringVar()
        self.var_search.trace_add("write", lambda *_: self.refresh_candidates())
        ttk.Entry(toolbar, textvariable=self.var_search, width=18).pack(side="left", padx=4)
        ttk.Label(toolbar, text="分类：").pack(side="left", padx=4)
        self.var_tier_filter = tk.StringVar(value="全部")
        combo = ttk.Combobox(toolbar, textvariable=self.var_tier_filter, values=TIERS,
                             width=14, state="readonly")
        combo.pack(side="left")
        combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_candidates())
        ttk.Label(toolbar, text="成功率≥%：").pack(side="left", padx=4)
        self.var_min_success = tk.StringVar(value="0")
        ttk.Entry(toolbar, textvariable=self.var_min_success, width=6).pack(side="left")
        ttk.Label(toolbar, text="延迟≤ms：").pack(side="left", padx=4)
        self.var_max_latency = tk.StringVar(value="")
        ttk.Entry(toolbar, textvariable=self.var_max_latency, width=8).pack(side="left")
        ttk.Button(toolbar, text="筛选", command=self.refresh_candidates).pack(side="left", padx=6)

        columns = ("ip", "port", "latency", "jitter", "success", "speed", "tier", "score")
        headings = {"ip": "IP", "port": "端口", "latency": "延迟中位数(ms)",
                    "jitter": "波动MAD(ms)", "success": "成功率", "speed": "下载(MB/s)",
                    "tier": "分类", "score": "综合评分"}
        self.candidate_tree = ttk.Treeview(page, columns=columns, show="headings",
                                           selectmode="extended")
        for col in columns:
            self.candidate_tree.heading(
                col, text=headings[col],
                command=lambda c=col: self._sort_candidates(c))
            self.candidate_tree.column(col, width=120, anchor="center")
        self.candidate_tree.column("ip", width=160)
        self.candidate_tree.pack(fill="both", expand=True, padx=10, pady=6)
        self.candidate_tree.bind("<Double-1>", lambda _e: self.show_candidate_detail())

        actions = ttk.Frame(page, padding=(10, 4))
        actions.pack(fill="x")
        ttk.Button(actions, text="查看详情", command=self.show_candidate_detail).pack(side="left", padx=4)
        ttk.Button(actions, text="复制 IP", command=lambda: self._copy_selected("ip")).pack(side="left", padx=4)
        ttk.Button(actions, text="复制连接参数", command=lambda: self._copy_selected("params")).pack(side="left", padx=4)
        ttk.Button(actions, text="删除选中", command=self._delete_selected_candidates).pack(side="left", padx=4)
        self.candidate_count_var = tk.StringVar(value="")
        ttk.Label(actions, textvariable=self.candidate_count_var).pack(side="right")

    def _candidate_rows(self) -> list[dict]:
        rows = list(self.candidates)
        search = self.var_search.get().strip()
        if search:
            rows = [c for c in rows if search in c["ip"]]
        tier = self.var_tier_filter.get()
        if tier != "全部":
            rows = [c for c in rows if c["tier"] == tier]
        try:
            min_success = float(self.var_min_success.get() or 0) / 100
        except ValueError:
            min_success = 0
        rows = [c for c in rows
                if (c["stats"].get("success_rate") or 0) >= min_success]
        if self.var_max_latency.get().strip():
            try:
                max_latency = float(self.var_max_latency.get())
                rows = [c for c in rows
                        if c["stats"].get("latency_median_ms") is not None
                        and c["stats"]["latency_median_ms"] <= max_latency]
            except ValueError:
                pass
        return rows

    def refresh_candidates(self) -> None:
        if self.current_task_id is not None:
            self.candidates = self.db.list_candidates(self.current_task_id)
        for item in self.candidate_tree.get_children():
            self.candidate_tree.delete(item)
        rows = self._candidate_rows()
        for c in rows:
            stats, speed = c["stats"], c["speed_stats"]
            rate = stats.get("success_rate")
            self.candidate_tree.insert("", "end", iid=str(c["id"]), values=(
                c["ip"], c["port"], fmt(stats.get("latency_median_ms")),
                fmt(stats.get("jitter_mad_ms")),
                "—" if rate is None else f"{rate * 100:.0f}%",
                fmt(speed.get("median_mb_per_s"), 2), c["tier"], fmt(c["score"]),
            ))
        self.candidate_count_var.set(f"共 {len(rows)} 条（当前任务）")

    def _sort_candidates(self, column: str) -> None:
        key_map = {
            "ip": lambda c: c["ip"], "port": lambda c: c["port"],
            "latency": lambda c: c["stats"].get("latency_median_ms") or 1e9,
            "jitter": lambda c: c["stats"].get("jitter_mad_ms") or 1e9,
            "success": lambda c: c["stats"].get("success_rate") or 0,
            "speed": lambda c: c["speed_stats"].get("median_mb_per_s") or 0,
            "tier": lambda c: c["tier"], "score": lambda c: c["score"] or 0,
        }
        if self._sort_key == column:
            self._sort_reverse = not self._sort_reverse
        else:
            self._sort_key, self._sort_reverse = column, column in ("success", "speed", "score")
        self.candidates.sort(key=key_map[column], reverse=self._sort_reverse)
        self.refresh_candidates()

    def _selected_candidates(self) -> list[dict]:
        ids = {int(i) for i in self.candidate_tree.selection()}
        return [c for c in self.candidates if c["id"] in ids]

    def _copy_selected(self, mode: str) -> None:
        selected = self._selected_candidates()
        if not selected:
            messagebox.showinfo("未选择", "请先在表格中选择候选线路。")
            return
        text = "\n".join(c["ip"] for c in selected) if mode == "ip" else \
            "\n\n".join(connection_params_text(c) for c in selected)
        self.clipboard_clear()
        self.clipboard_append(text)
        self.log(f"已复制 {len(selected)} 条{'IP' if mode == 'ip' else '连接参数'}")

    def _delete_selected_candidates(self) -> None:
        selected = self._selected_candidates()
        if not selected:
            return
        if not messagebox.askyesno("删除确认", f"删除选中的 {len(selected)} 条候选记录？"):
            return
        for c in selected:
            self.db.delete_candidate(c["id"])
        self.refresh_candidates()

    def show_candidate_detail(self) -> None:
        selected = self._selected_candidates()
        if not selected:
            messagebox.showinfo("未选择", "请先选择一条候选线路。")
            return
        detail = self.db.candidate_detail(selected[0]["id"])
        if detail is None:
            return
        window = tk.Toplevel(self)
        window.title(f"候选详情 {detail['ip']}:{detail['port']}")
        window.geometry("720x560")
        text = tk.Text(window, wrap="word")
        text.pack(fill="both", expand=True)
        lines = [f"IP：{detail['ip']}  端口：{detail['port']}  "
                 f"协议：{'https' if detail['tls'] else 'http'}  Host：{detail['host']}",
                 f"分类：{detail['tier']}  综合评分：{fmt(detail['score'])}",
                 f"发现时出口：{detail['discovery_exit_ip']}  "
                 f"Colo：{detail['colo']}  Loc：{detail['loc']}", "",
                 "分类依据："]
        lines += [f"  · {b}" for b in detail["basis"]]
        score = detail["score_detail"]
        if score:
            lines += ["", f"评分构成（实际权重已归一化）：{score.get('parts')} "
                          f"权重 {score.get('weights_used')} "
                          f"缺失维度 {score.get('missing')}"]
        if detail["asn"]:
            asn = detail["asn"]
            lines += ["", f"ASN：{asn}"]
        if detail["target"]:
            t = detail["target"]
            lines += ["", f"实际目标：{t['host']}{t['path']} "
                          f"{t['passes']}/{t['repeats']} 通过"]
        lines += ["", "每轮测试："]
        for r in detail["rounds"]:
            lines.append(
                f"  [{r['kind']}#{r['round_no']}] {'成功' if r['ok'] else '失败'} "
                f"TCP {fmt(r['tcp_ms'])}ms TLS {fmt(r['tls_ms'])}ms "
                f"TTFB {fmt(r['ttfb_ms'])}ms 总 {fmt(r['total_ms'])}ms "
                f"出口 {r['exit_ip'] or '—'} colo={r['colo'] or '—'} "
                f"{r['error'] or ''}")
        for r in detail["speed_runs"]:
            lines.append(f"  [测速#{r['run_no']}] "
                         f"{fmt(r['speed_mb_per_s'], 2)} MB/s "
                         f"实收 {r['received_bytes']} 字节 / {r['elapsed_s']}s "
                         f"源 {r['source_url']} {r['error'] or ''}")
        for r in detail["target_runs"]:
            lines.append(f"  [目标#{r['run_no']}] {'通过' if r['ok'] else '未通过'} "
                         f"状态 {r['http_status']} TTFB {fmt(r['ttfb_ms'])}ms "
                         f"{r['error'] or ''}")
        text.insert("1.0", "\n".join(lines))
        text.configure(state="disabled")

    # ---------------- 排名页 ----------------
    def _build_ranking_page(self, page) -> None:
        toolbar = ttk.Frame(page, padding=(10, 8))
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="排行榜：").pack(side="left")
        self.var_rank = tk.StringVar(value="综合评分")
        combo = ttk.Combobox(
            toolbar, textvariable=self.var_rank, state="readonly", width=18,
            values=["综合评分", "最低延迟", "最高速度", "最稳定", "实际目标表现"])
        combo.pack(side="left", padx=4)
        combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_ranking())
        ttk.Label(toolbar, text="评分 = 成功率/延迟/波动/速度加权，缺失维度自动归一化；"
                                "双击候选页条目看构成",
                  foreground="#666666").pack(side="left", padx=10)
        columns = ("rank", "ip", "port", "score", "latency", "jitter", "success",
                   "speed", "tier")
        headings = {"rank": "名次", "ip": "IP", "port": "端口", "score": "综合评分",
                    "latency": "延迟中位数(ms)", "jitter": "波动MAD(ms)",
                    "success": "成功率", "speed": "下载(MB/s)", "tier": "分类"}
        self.ranking_tree = ttk.Treeview(page, columns=columns, show="headings")
        for col in columns:
            self.ranking_tree.heading(col, text=headings[col])
            self.ranking_tree.column(col, width=118, anchor="center")
        self.ranking_tree.pack(fill="both", expand=True, padx=10, pady=6)

    def refresh_ranking(self) -> None:
        if self.current_task_id is not None:
            self.candidates = self.db.list_candidates(self.current_task_id)
        rows = list(self.candidates)
        mode = self.var_rank.get()
        if mode == "综合评分":
            rows.sort(key=lambda c: c["score"] or 0, reverse=True)
        elif mode == "最低延迟":
            rows.sort(key=lambda c: c["stats"].get("latency_median_ms") or 1e9)
        elif mode == "最高速度":
            rows.sort(key=lambda c: c["speed_stats"].get("median_mb_per_s") or 0,
                      reverse=True)
        elif mode == "最稳定":
            rows.sort(key=lambda c: (c["stats"].get("jitter_mad_ms") or 1e9,
                                     -(c["stats"].get("success_rate") or 0)))
        elif mode == "实际目标表现":
            def target_key(c):
                t = c["target"]
                if not t:
                    return (2, 0)
                return (0 if t["passed"] else 1, -(t["passes"] / max(t["repeats"], 1)))
            rows.sort(key=target_key)
        for item in self.ranking_tree.get_children():
            self.ranking_tree.delete(item)
        for rank, c in enumerate(rows, 1):
            stats, speed = c["stats"], c["speed_stats"]
            rate = stats.get("success_rate")
            self.ranking_tree.insert("", "end", values=(
                rank, c["ip"], c["port"], fmt(c["score"]),
                fmt(stats.get("latency_median_ms")), fmt(stats.get("jitter_mad_ms")),
                "—" if rate is None else f"{rate * 100:.0f}%",
                fmt(speed.get("median_mb_per_s"), 2), c["tier"]))

    # ---------------- 历史页 ----------------
    def _build_history_page(self, page) -> None:
        columns = ("id", "created", "mode", "status", "progress", "candidates", "baseline")
        headings = {"id": "任务", "created": "创建时间", "mode": "模式",
                    "status": "状态", "progress": "进度", "candidates": "候选数",
                    "baseline": "基准出口"}
        self.history_tree = ttk.Treeview(page, columns=columns, show="headings",
                                         selectmode="extended")
        for col in columns:
            self.history_tree.heading(col, text=headings[col])
            self.history_tree.column(col, width=140, anchor="center")
        self.history_tree.pack(fill="both", expand=True, padx=10, pady=6)
        actions = ttk.Frame(page, padding=(10, 4))
        actions.pack(fill="x")
        for label, command in [
                ("查看结果", self._history_view), ("恢复未完成任务", self._history_resume),
                ("按此配置重跑", self._history_rerun), ("导出此任务", self._history_export),
                ("比较选中两项", self._history_compare), ("删除任务", self._history_delete)]:
            ttk.Button(actions, text=label, command=command).pack(side="left", padx=4)

    def refresh_history(self) -> None:
        if not hasattr(self, "history_tree"):
            return
        for item in self.history_tree.get_children():
            self.history_tree.delete(item)
        status_cn = {"running": "运行中", "paused": "已暂停", "completed": "已完成",
                     "interrupted": "已中断"}
        for task in self.db.list_tasks():
            total = task["total_units"] or 0
            progress = f"{task['scanned']:,}/{total:,}" if total else "—"
            self.history_tree.insert("", "end", iid=str(task["id"]), values=(
                task["id"], task["created_at"],
                "随机" if task["scan_mode"] == "random" else "全量",
                status_cn.get(task["status"], task["status"]), progress,
                task["candidate_count"], task["baseline_ip"] or "—"))

    def _selected_task_ids(self) -> list[int]:
        return [int(i) for i in self.history_tree.selection()]

    def _history_view(self) -> None:
        ids = self._selected_task_ids()
        if not ids:
            return
        self.current_task_id = ids[0]
        self.candidates = self.db.list_candidates(ids[0])
        self.show_page("候选线路")

    def _history_resume(self) -> None:
        ids = self._selected_task_ids()
        if not ids:
            return
        task = self.db.get_task(ids[0])
        if task["status"] == "completed":
            messagebox.showinfo("已完成", "该任务已完成，无需恢复。")
            return
        self.current_task_id = ids[0]
        self.show_page("线路扫描")
        self.start_scan(resume_task_id=ids[0])

    def _history_rerun(self) -> None:
        ids = self._selected_task_ids()
        if not ids:
            return
        task = self.db.get_task(ids[0])
        cfg = task["config"]
        self.var_mode.set(cfg.get("scan_mode", "random"))
        self.var_sample.set(str(cfg.get("sample_size", 2000)))
        self.var_ports.set(cfg.get("ports", "443"))
        self.var_host.set(cfg.get("host", "speed.cloudflare.com"))
        self.var_concurrency.set(str(cfg.get("concurrency", 50)))
        self.var_rounds.set(str(cfg.get("rounds", 3)))
        self.show_page("线路扫描")
        self.log(f"已载入任务 {ids[0]} 的配置，确认后点“开始扫描”")

    def _history_export(self) -> None:
        ids = self._selected_task_ids()
        if not ids:
            return
        self.current_task_id = ids[0]
        self.candidates = self.db.list_candidates(ids[0])
        self.show_page("配置导出")

    def _history_compare(self) -> None:
        ids = self._selected_task_ids()
        if len(ids) != 2:
            messagebox.showinfo("比较", "请按住 Ctrl 选中两个任务再比较。")
            return
        result = self.db.compare_tasks(ids[0], ids[1])
        window = tk.Toplevel(self)
        window.title(f"任务 {ids[0]} 与 {ids[1]} 比较")
        window.geometry("640x480")
        text = tk.Text(window, wrap="word")
        text.pack(fill="both", expand=True)
        lines = [f"仅任务 {ids[0]} 有：{', '.join(result['only_a']) or '无'}",
                 f"仅任务 {ids[1]} 有：{', '.join(result['only_b']) or '无'}",
                 "", "共同候选："]
        for item in result["common"]:
            lines.append(f"  {item['ip']}:{item['port']} "
                         f"评分 {fmt(item['score_a'])} → {fmt(item['score_b'])} "
                         f"分类 {item['tier_a']} → {item['tier_b']}")
        text.insert("1.0", "\n".join(lines))
        text.configure(state="disabled")

    def _history_delete(self) -> None:
        ids = self._selected_task_ids()
        if not ids:
            return
        if not messagebox.askyesno("删除确认", f"删除选中的 {len(ids)} 个任务及其全部结果？"):
            return
        for task_id in ids:
            self.db.delete_task(task_id)
        self.refresh_history()

    # ---------------- 导出页 ----------------
    def _build_export_page(self, page) -> None:
        fmt_card = card(page, "导出格式（导出当前任务候选；候选页有选中时只导出选中）")
        self.var_export_format = tk.StringVar(value="csv")
        for value, label in [("csv", "CSV（Excel 可打开）"),
                             ("csv_legacy", "CSV 旧版字段（兼容原程序）"),
                             ("json", "JSON（完整测试数据）"),
                             ("txt", "TXT（连接参数列表）")]:
            ttk.Radiobutton(fmt_card, text=label, variable=self.var_export_format,
                            value=value).pack(anchor="w", pady=2)
        ttk.Button(fmt_card, text="选择位置并导出", command=self.do_export).pack(
            anchor="w", pady=8)

        copy_card = card(page, "连接参数复制")
        ttk.Label(copy_card, text="复制选中候选的 IP / PORT / PROTOCOL / HOST / SNI / "
                                  "延迟 / 波动 / 速度 / 成功率。").pack(anchor="w")
        ttk.Button(copy_card, text="复制选中连接参数",
                   command=lambda: self._copy_selected("params")).pack(anchor="w", pady=6)

        mihomo_card = card(page, "Mihomo / Clash 配置片段（可选）")
        ttk.Label(mihomo_card,
                  text="IP+端口+Host+SNI 只是连接参数，不是完整代理配置。\n"
                       "生成片段必须由您提供协议与认证参数，软件不会编造 UUID/密码。",
                  foreground="#555555").pack(anchor="w")
        self.var_protocol = tk.StringVar(value="vless")
        self.var_uuid = tk.StringVar()
        self.var_password = tk.StringVar()
        self.var_ws_path = tk.StringVar(value="/")
        fields = ttk.Frame(mihomo_card)
        fields.pack(anchor="w")
        labeled_entry(fields, "协议", self.var_protocol, 0, hint="vless / vmess / trojan")
        labeled_entry(fields, "UUID", self.var_uuid, 1, width=38)
        labeled_entry(fields, "密码（trojan）", self.var_password, 2, width=38)
        labeled_entry(fields, "WS 路径", self.var_ws_path, 3)
        ttk.Button(mihomo_card, text="生成并复制片段（选中候选）",
                   command=self._mihomo_copy).pack(anchor="w", pady=6)

    def _export_candidates(self) -> list[dict]:
        selected = self._selected_candidates()
        if selected:
            return selected
        if self.current_task_id is not None:
            return self.db.list_candidates(self.current_task_id)
        return self.candidates

    def do_export(self) -> None:
        candidates = self._export_candidates()
        if not candidates:
            messagebox.showinfo("无数据", "当前没有可导出的候选，请先扫描或在历史记录中选择任务。")
            return
        fmt_name = self.var_export_format.get()
        ext = {"csv": ".csv", "csv_legacy": ".csv", "json": ".json", "txt": ".txt"}[fmt_name]
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        initial = self.settings.export_dir or str(Path.home())
        path = filedialog.asksaveasfilename(
            title="导出候选线路", initialdir=initial,
            initialfile=f"cloudflare_routes_{stamp}{ext}",
            defaultextension=ext)
        if not path:
            return
        try:
            if fmt_name == "csv":
                export_csv(candidates, Path(path))
            elif fmt_name == "csv_legacy":
                export_csv(candidates, Path(path), legacy=True)
            elif fmt_name == "json":
                task = self.db.get_task(self.current_task_id) if self.current_task_id else None
                detailed = [self.db.candidate_detail(c["id"]) or c for c in candidates]
                export_json(detailed, Path(path), task)
            else:
                export_txt(candidates, Path(path))
        except OSError as exc:
            messagebox.showerror("导出失败", str(exc))
            return
        self.settings.export_dir = str(Path(path).parent)
        self.settings.save()
        self.log(f"已导出 {len(candidates)} 条到 {path}")
        messagebox.showinfo("导出完成", f"已导出 {len(candidates)} 条候选到：\n{path}")

    def _mihomo_copy(self) -> None:
        selected = self._selected_candidates() or self._export_candidates()[:1]
        if not selected:
            messagebox.showinfo("无数据", "请先在候选页选择一条线路。")
            return
        try:
            snippets = [mihomo_snippet(
                c, protocol=self.var_protocol.get(), uuid=self.var_uuid.get(),
                password=self.var_password.get(), ws_path=self.var_ws_path.get())
                for c in selected]
        except ValueError as exc:
            messagebox.showerror("参数不足", str(exc))
            return
        self.clipboard_clear()
        self.clipboard_append("proxies:\n" + "".join(snippets))
        self.log(f"已复制 {len(snippets)} 条 Mihomo 配置片段")

    # ---------------- 设置页 ----------------
    def _build_settings_page(self, page) -> None:
        s = self.settings
        self.set_vars: dict[str, tk.StringVar] = {}

        def add(card_frame, label, key, value, row, hint=""):
            var = tk.StringVar(value=str(value))
            self.set_vars[key] = var
            labeled_entry(card_frame, label, var, row, width=26, hint=hint)

        scan_card = card(page, "默认扫描与测速")
        add(scan_card, "默认随机数量", "sample_size", s.sample_size, 0)
        add(scan_card, "默认并发", "concurrency", s.concurrency, 1)
        add(scan_card, "默认端口", "ports", s.ports, 2)
        add(scan_card, "测速链接（HTTPS）", "speed_url", s.speed_url, 3)
        add(scan_card, "测速时长（秒/个）", "speed_duration_s", s.speed_duration_s, 4)
        add(scan_card, "测速流量上限（MB/个）", "speed_max_mb", s.speed_max_mb, 5)
        add(scan_card, "测速候选上限", "speed_max_candidates", s.speed_max_candidates, 6)

        target_card = card(page, "实际目标验证（只测您有权访问的目标）")
        add(target_card, "目标域名", "target_host", s.target_host, 0)
        add(target_card, "SNI（空=域名）", "target_sni", s.target_sni, 1)
        add(target_card, "测试路径", "target_path", s.target_path, 2)
        add(target_card, "预期状态码", "target_expected_status",
            s.target_expected_status, 3)
        add(target_card, "重复次数", "target_repeats", s.target_repeats, 4)

        asn_card = card(page, "ASN 查询")
        self.var_asn_provider = tk.StringVar(value=s.asn_provider)
        ttk.Label(asn_card, text="数据源").grid(row=0, column=0, sticky="e", padx=4, pady=3)
        ttk.Combobox(asn_card, textvariable=self.var_asn_provider,
                     values=["ipwho.is", "ip-api.com"], state="readonly",
                     width=24).grid(row=0, column=1, sticky="w", padx=4)
        ttk.Label(asn_card, text="ASN 只作归属线索，不单独证明特殊线路。",
                  foreground="#666666").grid(row=0, column=2, sticky="w", padx=4)

        score_card = card(page, "评分权重与分类门槛")
        w, th = s.weights, s.thresholds
        add(score_card, "权重：成功率", "w_success", w.get("success", 40), 0)
        add(score_card, "权重：延迟", "w_latency", w.get("latency", 25), 1)
        add(score_card, "权重：波动", "w_jitter", w.get("jitter", 20), 2)
        add(score_card, "权重：速度", "w_speed", w.get("speed", 15), 3)
        add(score_card, "疑似：最低成功率(0-1)", "th_suspected",
            th.get("suspected_min_success_rate", 0.8), 4)
        add(score_card, "优选：最低成功率(0-1)", "th_stable_rate",
            th.get("stable_min_success_rate", 1.0), 5)
        add(score_card, "优选：延迟上限(ms)", "th_latency",
            th.get("stable_max_latency_median_ms", 150), 6)
        add(score_card, "优选：波动上限(ms)", "th_jitter",
            th.get("stable_max_jitter_mad_ms", 30), 7)
        add(score_card, "优选：速度下限(MB/s)", "th_speed",
            th.get("stable_min_speed_mb_per_s", 1.0), 8)

        ttk.Button(page, text="保存设置", command=self.save_settings).pack(
            anchor="w", padx=10, pady=8)
        ttk.Label(page, text=f"数据保存在本机：{data_dir()}（历史、设置、日志；不上传、无遥测）",
                  foreground="#666666").pack(anchor="w", padx=10)

    def save_settings(self) -> None:
        s, v = self.settings, self.set_vars
        try:
            s.sample_size = max(1, int(v["sample_size"].get()))
            s.concurrency = max(1, int(v["concurrency"].get()))
            s.ports = v["ports"].get().strip() or "443"
            s.speed_url = v["speed_url"].get().strip()
            s.speed_duration_s = float(v["speed_duration_s"].get())
            s.speed_max_mb = float(v["speed_max_mb"].get())
            s.speed_max_candidates = max(0, int(v["speed_max_candidates"].get()))
            s.target_host = v["target_host"].get().strip()
            s.target_sni = v["target_sni"].get().strip()
            s.target_path = v["target_path"].get().strip() or "/"
            s.target_expected_status = int(v["target_expected_status"].get())
            s.target_repeats = max(1, int(v["target_repeats"].get()))
            s.asn_provider = self.var_asn_provider.get()
            s.weights = {"success": float(v["w_success"].get()),
                         "latency": float(v["w_latency"].get()),
                         "jitter": float(v["w_jitter"].get()),
                         "speed": float(v["w_speed"].get())}
            th = dict(s.thresholds)
            th.update({
                "suspected_min_success_rate": float(v["th_suspected"].get()),
                "stable_min_success_rate": float(v["th_stable_rate"].get()),
                "stable_max_latency_median_ms": float(v["th_latency"].get()),
                "stable_max_jitter_mad_ms": float(v["th_jitter"].get()),
                "stable_min_speed_mb_per_s": float(v["th_speed"].get()),
            })
            s.thresholds = th
        except ValueError as exc:
            messagebox.showerror("设置无效", f"请检查数字格式：{exc}")
            return
        s.save()
        self.var_sample.set(str(s.sample_size))
        self.var_concurrency.set(str(s.concurrency))
        self.var_ports.set(s.ports)
        self.log("设置已保存")
        messagebox.showinfo("已保存", "设置已保存，下次扫描生效。")

    # ---------------- 事件与退出 ----------------
    def _poll_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        self.after(100, self._poll_events)

    def _handle_event(self, event: dict) -> None:
        kind = event.get("type")
        if kind == "log":
            self.log(event["message"])
        elif kind == "phase":
            self.phase_var.set(event.get("message", ""))
            self.log(event.get("message", ""))
        elif kind == "baseline":
            self.baseline_var.set(f"基准出口：{event['baseline_ip']}（已确认）")
            self.log(event["message"])
        elif kind == "baseline_evidence":
            self._handle_baseline_evidence(event["evidence"])
        elif kind == "baseline_needed":
            self._set_running_ui(False)
            self._handle_baseline_evidence(event["evidence"], then_start=True)
        elif kind == "progress":
            total, done = event["total"], event["done"]
            self.progress.configure(maximum=max(total, 1), value=done)
            eta = event.get("eta_s")
            self.progress_var.set(
                f"已完成 {done:,}/{total:,}  成功 {event['succeeded']:,}  "
                f"失败 {event['failed']:,}  候选 {event['candidates']}  "
                f"速度 {event.get('speed_per_s') or '—'} 项/秒  "
                f"预计剩余 {'—' if eta is None else f'{eta} 秒'}")
        elif kind == "candidate":
            self.log(event["message"])
        elif kind == "verified":
            self.log(event["message"])
            self.progress.configure(maximum=event["total"], value=event["done"])
            self.progress_var.set(f"复测验证 {event['done']}/{event['total']}")
            self.refresh_candidates()
        elif kind == "status":
            self.log(event.get("message", ""))
        elif kind == "done":
            self.log(event["message"])
            self.status_var.set("状态：就绪")
            self.updated_var.set(f"更新于 {datetime.now():%H:%M:%S}")
            if event.get("task_id"):
                self.current_task_id = event["task_id"]
            self.refresh_candidates()
            self.refresh_ranking()
            self.refresh_history()
        elif kind == "engine_finished":
            self._set_running_ui(False)
            if event.get("task_id"):
                self.current_task_id = event["task_id"]
                self.refresh_candidates()
                self.refresh_history()
        elif kind == "error":
            self.log(f"错误：{event['message']}")
            self.status_var.set("状态：出错（详见日志）")
            self.btn_baseline.configure(state="normal")

    def _on_close(self) -> None:
        if self.engine_thread and self.engine_thread.is_alive():
            if not messagebox.askyesno(
                    "扫描进行中",
                    "扫描正在运行。退出将停止扫描，任务状态会保存，"
                    "下次可在历史记录中恢复。确定退出吗？"):
                return
            if self.engine:
                self.engine.stop()
            self.engine_thread.join(timeout=5)
        self.settings.save()
        self.db.close()
        self.destroy()


def launch() -> None:
    logging.basicConfig(
        filename=str(data_dir() / "logs" / "app.log"), level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s", encoding="utf-8")
    MainWindow().mainloop()
