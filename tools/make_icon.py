"""Draws the app icon (a radar-style sentinel) and writes assets/icon-1024.png and assets/AppIcon.icns.
Needs Pillow. Not needed to run the app; the generated files are committed."""

import io
import math
import os
import struct

from PIL import Image, ImageChops, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "assets")
S = 2048  # draw big, scale down for smooth edges


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def gradient(size, c1, c2):
    img = Image.new("RGB", (size, size))
    px = img.load()
    for y in range(size):
        for x in range(size):
            px[x, y] = lerp(c1, c2, (x + y) / (2.0 * size))
    return img


def draw():
    # squircle-ish background with a deep blue vertical gradient
    bg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([100, 100, S - 100, S - 100], radius=int(S * 0.225), fill=255)
    base = Image.new("RGB", (S, S))
    bpx = base.load()
    for y in range(S):
        c = lerp((16, 26, 44), (6, 10, 18), y / S)
        for x in range(S):
            bpx[x, y] = c
    bg.paste(base, (0, 0), mask)

    layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    cx = cy = S // 2
    teal, blue = (55, 240, 198), (77, 141, 255)

    # soft glow behind the rings
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse([cx - 640, cy - 640, cx + 640, cy + 640], fill=teal + (70,))
    glow = glow.filter(ImageFilter.GaussianBlur(120))
    bg = Image.alpha_composite(bg, glow)

    grad = gradient(S, teal, blue).convert("RGBA")
    ring = Image.new("L", (S, S), 0)
    rd = ImageDraw.Draw(ring)
    for r, w, a in ((760, 70, 255), (470, 46, 150), (190, 0, 0)):
        if w:
            rd.ellipse([cx - r, cy - r, cx + r, cy + r], outline=a, width=w)
    layer.paste(grad, (0, 0), ring)

    # radar sweep wedge
    wedge = Image.new("L", (S, S), 0)
    wd = ImageDraw.Draw(wedge)
    wd.pieslice([cx - 740, cy - 740, cx + 740, cy + 740], start=-90, end=-20, fill=210)
    fade = Image.new("L", (S, S), 0)
    fpx = fade.load()
    wpx = wedge.load()
    for y in range(cy - 760, cy + 760, 1):
        for x in range(cx - 760, cx + 760, 1):
            if wpx[x, y]:
                ang = math.degrees(math.atan2(y - cy, x - cx)) + 90  # 0 at top, grows clockwise
                fpx[x, y] = int(max(0, min(255, 40 + 215 * (ang / 70.0))))
    wedge = ImageChops.multiply(wedge, fade)
    layer.paste(grad, (0, 0), wedge)

    # sweep edge line and the blip
    d.line([cx, cy, cx, cy - 740], fill=(255, 255, 255, 235), width=26)
    d.ellipse([cx - 78, cy - 78, cx + 78, cy + 78], fill=(255, 255, 255, 255))
    bx, by = cx + 300, cy - 270
    d.ellipse([bx - 52, by - 52, bx + 52, by + 52], fill=(255, 255, 255, 255))
    halo = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(halo).ellipse([bx - 120, by - 120, bx + 120, by + 120], fill=teal + (120,))
    layer = Image.alpha_composite(layer, halo.filter(ImageFilter.GaussianBlur(30)))

    out = Image.alpha_composite(bg, layer)
    # subtle rim highlight
    rim = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(rim).rounded_rectangle([100, 100, S - 100, S - 100], radius=int(S * 0.225), outline=(255, 255, 255, 38), width=6)
    out = Image.alpha_composite(out, rim)
    return out.resize((1024, 1024), Image.LANCZOS)


def icns(img):
    chunks = []
    for code, px in ((b"ic07", 128), (b"ic08", 256), (b"ic09", 512), (b"ic10", 1024)):
        buf = io.BytesIO()
        img.resize((px, px), Image.LANCZOS).save(buf, "PNG")
        data = buf.getvalue()
        chunks.append(code + struct.pack(">I", len(data) + 8) + data)
    body = b"".join(chunks)
    return b"icns" + struct.pack(">I", len(body) + 8) + body


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    icon = draw()
    icon.save(os.path.join(OUT, "icon-1024.png"))
    with open(os.path.join(OUT, "AppIcon.icns"), "wb") as f:
        f.write(icns(icon))
    print("wrote", os.path.abspath(OUT))
