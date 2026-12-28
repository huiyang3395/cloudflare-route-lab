"""历史记录门面：界面层只依赖这里，不直接拼 SQL。"""
from .database import Database

__all__ = ["Database"]
