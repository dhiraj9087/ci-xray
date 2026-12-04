from io import BytesIO

from PIL import Image

from ci_xray.render import badge_svg, card_png


def test_card_is_a_linkedin_sized_png() -> None:
    png = card_png("psf/requests", "B", 80, {"critical": 0, "high": 1, "medium": 2, "low": 3})
    img = Image.open(BytesIO(png))
    assert (img.format, img.size) == ("PNG", (1200, 627))


def test_card_handles_very_long_names() -> None:
    name = "an-organisation-with-a-long-name/" + "r" * 100
    assert Image.open(BytesIO(card_png(name, "F", 0, {}))).size == (1200, 627)


def test_badge_shows_grade_or_not_scanned() -> None:
    assert "A · 96" in badge_svg("A", 96)
    assert "not scanned" in badge_svg(None, None)
