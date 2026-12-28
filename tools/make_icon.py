"""生成 assets/app.ico（PNG 内嵌 ICO）。图标为二进制，不入 Git 推送，
构建时由本脚本生成，保证仓库纯文本可复现。"""
import struct
import zlib
from pathlib import Path

W = H = 64
rows = []
for y in range(H):
    row = bytearray([0])
    for x in range(W):
        r, g, b, a = 243, 128, 32, 255
        if 26 <= x <= 37 and 12 <= y <= 51:
            r, g, b = 255, 255, 255
        if 14 <= x <= 49 and 26 <= y <= 37:
            r, g, b = 255, 255, 255
        row += bytes([r, g, b, a])
    rows.append(bytes(row))
raw = b"".join(rows)


def chunk(tag, data):
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


png = (b"\x89PNG\r\n\x1a\n"
       + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(raw))
       + chunk(b"IEND", b""))
ico = (struct.pack("<HHH", 0, 1, 1)
       + struct.pack("<BBBBHHII", W % 256, H % 256, 0, 0, 1, 32, len(png), 22)
       + png)
out = Path(__file__).resolve().parent.parent / "assets" / "app.ico"
out.parent.mkdir(exist_ok=True)
out.write_bytes(ico)
print(f"icon written: {out} ({len(ico)} bytes)")
