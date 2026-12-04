import os
import struct
import zlib

os.makedirs("icons", exist_ok=True)
W = H = 128
rows = []
for y in range(H):
    row = bytearray()
    for x in range(W):
        # Deep slate/navy gradient rounded square
        dx = max(0, abs(x - 63.5) - 48)
        dy = max(0, abs(y - 63.5) - 48)
        if dx * dx + dy * dy > 16 * 16:
            row.extend((0, 0, 0, 0))
            continue
        r = int(12 + (y / H) * 18)
        g = int(18 + (x / W) * 26)
        b = int(38 + (y / H) * 32)
        a = 255
        # Cyan/emerald shield outline & inner AI circuit dot
        nx = (x - 64) / 42.0
        ny = (y - 60) / 46.0
        shield_top = ny >= -0.78
        shield_side = abs(nx) <= (0.82 if ny < 0.05 else max(0.0, 0.82 * (1.0 - ((ny - 0.05) / 0.95) ** 1.35)))
        in_shield = shield_top and shield_side and ny <= 0.96
        inner_side = abs(nx) <= (0.64 if ny < 0.05 else max(0.0, 0.64 * (1.0 - ((ny - 0.05) / 0.82) ** 1.35)))
        in_inner = ny >= -0.60 and inner_side and ny <= 0.78
        if in_shield and not in_inner:
            r, g, b = 16, 220, 175
        elif in_inner:
            # Checkmark / lock core
            dist_c = ((x - 64) ** 2 + (y - 60) ** 2) ** 0.5
            if dist_c < 11:
                r, g, b = 56, 189, 248
            elif abs((x - 64)) < 3 and 60 <= y <= 84:
                r, g, b = 56, 189, 248
            elif abs(y - 60) < 3 and 46 <= x <= 82:
                r, g, b = 16, 220, 175
            else:
                r, g, b = 18, 32, 56
        row.extend((r, g, b, a))
    rows.append(b"\x00" + bytes(row))

def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

ihdr = struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b"")
with open("icons/icon128.png", "wb") as f:
    f.write(png)
print("Generated icons/icon128.png:", len(png), "bytes")
