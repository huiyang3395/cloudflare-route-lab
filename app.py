"""兼容入口：与 main.py 相同，供打包工具选择。"""
from main import main

if __name__ == "__main__":
    raise SystemExit(main())
