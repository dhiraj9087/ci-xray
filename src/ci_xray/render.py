"""The shareable scorecard (PNG, sized for LinkedIn) and the README badge (SVG)."""
from io import BytesIO

from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 1200, 627  # LinkedIn's recommended link-preview size
INK, MUTED, LINE = "#16181d", "#5b6170", "#e3e5ea"
GRADE_COLORS = {"A": "#2f855a", "B": "#3c7d4a", "C": "#b7791f", "D": "#d9480f", "F": "#b4232c"}
SEVERITY_COLORS = {"critical": "#b4232c", "high": "#d9480f", "medium": "#b7791f", "low": "#4a5568"}


def _font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    # Pillow's built-in scalable font: no font files to ship or license.
    return ImageFont.load_default(size=size)


def _fit(draw: ImageDraw.ImageDraw, text: str, max_width: int, size: int) -> int:
    """Largest font size (down from size) at which text fits max_width."""
    while size > 24 and draw.textlength(text, font=_font(size)) > max_width:
        size -= 2
    return size


def card_png(repo: str, grade: str, score: int, counts: dict[str, int]) -> bytes:
    img = Image.new("RGB", (WIDTH, HEIGHT), "white")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, WIDTH, 10], fill=GRADE_COLORS.get(grade, INK))

    d.text((72, 70), "CI/CD SECURITY GRADE", font=_font(26), fill=MUTED)
    if _fit(d, repo, 700, 64) >= 44:
        lines = [repo]
    else:  # long names: owner on one line, repository on the next
        owner, _, name = repo.partition("/")
        lines = [owner + "/", name]
    y = 112
    for line in lines:
        size = _fit(d, line, 700, 64 if len(lines) == 1 else 52)
        d.text((72, y), line, font=_font(size), fill=INK,
               stroke_width=1 if size >= 40 else 0, stroke_fill=INK)
        y += size + 10

    x = 72
    for sev in ("critical", "high", "medium", "low"):
        number, label = str(counts.get(sev, 0)), sev
        color = SEVERITY_COLORS[sev] if counts.get(sev, 0) else LINE  # zero is good news
        d.text((x, 280), number, font=_font(56), fill=color, stroke_width=1, stroke_fill=color)
        d.text((x, 348), label, font=_font(24), fill=MUTED)
        x += max(150, int(d.textlength(number, font=_font(56))) + 60)

    d.line([72, 470, WIDTH - 72, 470], fill=LINE, width=2)
    d.text((72, 500), "Scanned by zizmor · poutine · actionlint · gitleaks",
           font=_font(24), fill=MUTED)
    d.text((72, 540), "CI X-ray", font=_font(30), fill=INK, stroke_width=1, stroke_fill=INK)

    cx, cy, r = 990, 250, 150
    color = GRADE_COLORS.get(grade, INK)
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=color)
    d.text((cx, cy - 18), grade, font=_font(170), fill="white", anchor="mm",
           stroke_width=3, stroke_fill="white")
    d.text((cx, cy + 92), f"{score}/100", font=_font(36), fill="white", anchor="mm")

    out = BytesIO()
    img.save(out, format="PNG", optimize=True)
    return out.getvalue()


def badge_svg(grade: str | None, score: int | None) -> str:
    """A shields-style badge. grade=None means the repo hasn't been scanned yet."""
    label = "CI X-ray"
    value = f"{grade} · {score}" if grade is not None else "not scanned"
    color = GRADE_COLORS.get(grade or "", "#9aa0aa")
    lw, vw = 62, 12 + 7 * len(value)  # widths tuned for 11px Verdana
    w = lw + vw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="20" role="img" '
        f'aria-label="{label}: {value}"><title>{label}: {value}</title>'
        f'<rect width="{lw}" height="20" rx="3" fill="#555"/>'
        f'<rect x="{lw}" width="{vw}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{lw}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" '
        f'text-anchor="middle"><text x="{lw / 2}" y="14">{label}</text>'
        f'<text x="{lw + vw / 2}" y="14">{value}</text></g></svg>'
    )
