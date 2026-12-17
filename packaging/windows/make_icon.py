#!/usr/bin/env python3
"""Generate cypherstack.ico from assets/logo.png (the chrome scorpion).

Reproducible with Pillow. The logo is a wide scene; an icon needs
the emblem, not the smoke around it, so two square crops are used:
the full ring with the scorpion for the large sizes (desktop,
installer), and a tighter crop on the neon plate for the small
sizes (taskbar, Start Menu list), where the whole ring would
shrink into an unreadable dark smudge but the pink mark on dark
chrome still reads at 16 pixels. Corners are rounded with
transparency so the icon sits on any desktop colour.

Crops are fractions of the source, measured on the shipped
1024x819 logo; if the logo is ever replaced, re-measure them and
look at cypherstack-icon-preview.png before shipping.
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageEnhance

ROOT = Path(__file__).resolve().parents[2]
SIZES = [16, 24, 32, 48, 64, 128, 256]
# (left, top, side) as fractions of width/height/width. The emblem
# ring spans roughly x 0.11..0.90, y 0.03..0.97 of the logo; the
# neon plate roughly x 0.29..0.69, y 0.12..0.67, with the
# scorpion's head and claws just below it.
EMBLEM = (0.105, 0.005, 0.795)
PLATE = (0.255, 0.075, 0.485)


def _crop(logo: Image.Image, spec) -> Image.Image:
    left_f, top_f, side_f = spec
    side = int(logo.width * side_f)
    left = min(int(logo.width * left_f), logo.width - side)
    top = min(int(logo.height * top_f), logo.height - side)
    return logo.crop((left, max(top, 0), left + side,
                      max(top, 0) + side))


def _rounded(img: Image.Image, radius_f: float = 0.16) -> Image.Image:
    scale = 4
    mask = Image.new("L", (img.width * scale, img.height * scale), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        [0, 0, mask.width - 1, mask.height - 1],
        radius=int(mask.width * radius_f), fill=255)
    out = img.convert("RGBA")
    out.putalpha(mask.resize(img.size, Image.LANCZOS))
    return out


def draw(logo: Image.Image, size: int) -> Image.Image:
    source = _crop(logo, EMBLEM if size >= 64 else PLATE)
    img = source.resize((size, size), Image.LANCZOS)
    if size < 64:
        # Small sizes lose contrast to downscaling; give the neon
        # back its edge instead of shipping a grey blur.
        img = ImageEnhance.Color(img).enhance(1.25)
        img = ImageEnhance.Contrast(img).enhance(1.12)
        img = ImageEnhance.Sharpness(img).enhance(1.6)
    return _rounded(img)


def main() -> int:
    logo = Image.open(ROOT / "assets" / "logo.png").convert("RGB")
    imgs = [draw(logo, n) for n in SIZES]
    out = Path(__file__).with_name("cypherstack.ico")
    imgs[-1].save(out, format="ICO",
                  sizes=[(n, n) for n in SIZES],
                  append_images=imgs[:-1])
    # Preview for human inspection: every size at native pixels on
    # a mid-grey ground, plus the large one, so "readable small"
    # is looked at, not assumed.
    preview = Image.new("RGBA", (820, 300), (120, 120, 128, 255))
    preview.alpha_composite(imgs[-1], (16, 16))
    x = 300
    for img in imgs[:-1]:
        preview.alpha_composite(img, (x, 16))
        preview.alpha_composite(
            img.resize((img.width * 3, img.height * 3),
                       Image.NEAREST) if img.width <= 32 else img,
            (x, 170))
        x += max(img.width, img.width * 3 if img.width <= 32 else 0) + 14
    preview.save(Path(__file__).with_name(
        "cypherstack-icon-preview.png"))
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
