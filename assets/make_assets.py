"""Build the UI logo assets from the official Delta logo.

    python assets/make_assets.py [path/to/Delta Logo_RGB_2026.jpg] [--mark-box x0,y0,x1,y1]

--mark-box crops the icon mark by hand (source pixels, x1/y1 exclusive), for
logos whose mark is not separated from the text by a blank column, e.g.
    python assets/make_assets.py assets/backup/BACnet/cropped-BACnet-logo-300.png --mark-box 0,0,62,42

Outputs (next to this script):
    logo.png         full logo, original colors on white (header bar)
    mark.png         brand mark only, transparent outside, 256x256
    app.ico          window / taskbar icon (16 - 256 px)

Needs Pillow (installed in .venv as a matplotlib dependency). The UI itself
only reads the generated files, so Pillow is not needed at runtime.
"""

import sys
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
DEFAULT_SOURCE = HERE.parent / "Delta Logo_RGB_2026.jpg"


def mark_bounds(img: Image.Image) -> int:
    """Right edge of the triangle mark = first fully white column after the ink starts."""
    rgb = img.convert("RGB")
    w, h = rgb.size

    def blank(x: int) -> bool:
        return all(min(rgb.getpixel((x, y))) > 235 for y in range(h))

    start = next(x for x in range(w) if not blank(x))
    return next(x for x in range(start, w) if blank(x))


def to_transparent(img: Image.Image) -> Image.Image:
    """Make only the white *outside* the mark transparent (anti-aliasing kept).

    The background is found by flood-filling light pixels from the image
    border, so white details inside the mark stay white. For those background
    pixels alpha comes from the darkest channel (white = 255 in every channel,
    a saturated brand color has at least one low channel):
    alpha = (255 - min(p)) / (255 - min(brand)). Works for blue and red marks.
    """
    from collections import Counter, deque

    rgb = img.convert("RGB")
    w, h = rgb.size
    raw = rgb.tobytes()
    pixels = [tuple(raw[i : i + 3]) for i in range(0, len(raw), 3)]
    # brand color = most common clearly non-white color (robust to JPEG noise)
    brand = Counter(p for p in pixels if min(p) < 128).most_common(1)[0][0]
    span = max(1, 255 - min(brand))
    light = [min(p) > min(brand) + 20 for p in pixels]  # background or edge blend

    outside = [False] * (w * h)
    queue = deque(i for i in range(w * h) if (i % w in (0, w - 1) or i // w in (0, h - 1)) and light[i])
    for i in queue:
        outside[i] = True
    while queue:
        i = queue.popleft()
        x, y = i % w, i // w
        for nx, ny in ((x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)):
            if 0 <= nx < w and 0 <= ny < h:
                j = ny * w + nx
                if light[j] and not outside[j]:
                    outside[j] = True
                    queue.append(j)

    out = Image.new("RGBA", rgb.size)
    out.putdata(
        [
            (*brand, max(0, min(255, round((255 - min(p)) * 255 / span)))) if outside[i] else (*p, 255)
            for i, p in enumerate(pixels)
        ]
    )
    return out


def fill_holes(img: Image.Image) -> Image.Image:
    """Paint transparent areas inside the mark's convex outline (e.g. knocked-out
    letters and stripes) white, so the icon looks like the logo on white even on a
    dark taskbar. Everything outside the outline stays transparent."""
    from PIL import ImageDraw, ImageFilter

    w, h = img.size
    alpha = img.getchannel("A")
    data = alpha.load()
    pts = []
    for y in range(h):  # leftmost / rightmost opaque pixel of every row
        xs = [x for x in range(w) if data[x, y] >= 128]
        if xs:
            pts += [(xs[0], y), (xs[-1], y)]
    if len(pts) < 3:
        return img

    def cross(o, a, b):
        return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])

    pts = sorted(set(pts))  # Andrew's monotone chain convex hull
    lower, upper = [], []
    for pt in pts:
        while len(lower) >= 2 and cross(lower[-2], lower[-1], pt) <= 0:
            lower.pop()
        lower.append(pt)
    for pt in reversed(pts):
        while len(upper) >= 2 and cross(upper[-2], upper[-1], pt) <= 0:
            upper.pop()
        upper.append(pt)
    hull = lower[:-1] + upper[:-1]

    inside = Image.new("L", img.size, 0)
    ImageDraw.Draw(inside).polygon(hull, fill=255)
    inside = inside.filter(ImageFilter.MinFilter(3))  # stay just inside the edge
    base = Image.new("RGBA", img.size, (255, 255, 255, 0))
    base.putalpha(inside)
    return Image.alpha_composite(base, img)


def main() -> None:
    args = sys.argv[1:]
    mark_box = None
    if "--mark-box" in args:
        i = args.index("--mark-box")
        mark_box = tuple(int(v) for v in args[i + 1].split(","))
        del args[i : i + 2]
    source = Path(args[0]) if args else DEFAULT_SOURCE
    src = Image.open(source)  # any format Pillow reads (a ".jpg" may really be WebP/PNG)
    alpha_src = None
    if src.mode in ("RGBA", "LA", "P"):  # real transparency: flatten onto white for the logo
        alpha_src = src.convert("RGBA")
        white = Image.new("RGBA", src.size, (255, 255, 255, 255))
        src = Image.alpha_composite(white, alpha_src)
    logo = src.convert("RGB")
    logo.save(HERE / "logo.png", optimize=True)

    if mark_box is not None:
        box = mark_box
        right = box[2]
    else:
        right = mark_bounds(logo)
        box = (0, 0, right, logo.height)
    if alpha_src is not None and alpha_src.getchannel("A").getextrema()[0] < 255:
        mark = fill_holes(alpha_src.crop(box))  # use the source's own alpha
    else:
        mark = to_transparent(logo.crop(box))
    mark = mark.crop(mark.getchannel("A").getbbox())  # trim empty margins before centering
    # center on a square canvas with a little margin
    side = round(max(mark.size) * 1.08)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(mark, ((side - mark.width) // 2, (side - mark.height) // 2), mark)
    canvas = canvas.resize((256, 256), Image.LANCZOS)
    canvas.save(HERE / "mark.png", optimize=True)
    canvas.save(HERE / "app.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
    print(f"source {source.name} {logo.size} -> mark width {right}px")
    for name in ("logo.png", "mark.png", "app.ico"):
        print(f"  {name}: {(HERE / name).stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
