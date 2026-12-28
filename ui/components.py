"""界面小组件：卡片、标签输入行。"""
from __future__ import annotations

import tkinter as tk
from tkinter import ttk


def card(parent, title: str) -> ttk.LabelFrame:
    frame = ttk.LabelFrame(parent, text=title, padding=10)
    frame.pack(fill="x", padx=10, pady=6)
    return frame


def labeled_entry(parent, label: str, var: tk.Variable, row: int,
                  width: int = 18, hint: str = "") -> ttk.Entry:
    ttk.Label(parent, text=label).grid(row=row, column=0, sticky="e", padx=4, pady=3)
    entry = ttk.Entry(parent, textvariable=var, width=width)
    entry.grid(row=row, column=1, sticky="w", padx=4, pady=3)
    if hint:
        ttk.Label(parent, text=hint, foreground="#666666").grid(
            row=row, column=2, sticky="w", padx=4, pady=3)
    return entry


def fmt(value, digits=1, suffix=""):
    if value is None or value == "":
        return "—"
    if isinstance(value, float):
        return f"{value:.{digits}f}{suffix}"
    return f"{value}{suffix}"
