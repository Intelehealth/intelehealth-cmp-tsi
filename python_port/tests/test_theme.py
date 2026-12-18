"""The web app carries the Intelehealth theme from one shared place.

`web/theme.css` holds the palette, the font and the brand strip; `web/theme.js`
remaps Tailwind's teal palette to the brand indigo. Every styled page links both.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WEB = REPO / "web"

PALETTE = {
    "--tsi-primary": "#321a94",
    "--ih-primary-hover": "#2f1e91",
    "--ih-primary-dark": "#2a2750",
    "--ih-primary-tint": "#b5aaea",
    "--background": "#f7f6ff",
    "--ih-nav-active": "#ebe8fb",
    "--tsi-dark": "#2a2750",
    "--ih-accent": "#ea315b",
}


def test_theme_assets_are_present():
    for rel in (
        "theme.css",
        "theme.js",
        "assets/intelehealth-logo.png",
        "assets/favicon.png",
        "assets/fonts/QuattrocentoSans-Regular.woff2",
        "assets/fonts/QuattrocentoSans-Bold.woff2",
        "assets/fonts/OFL.txt",
    ):
        assert (WEB / rel).is_file(), rel
    assert (WEB / "assets/intelehealth-logo.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert (WEB / "assets/fonts/QuattrocentoSans-Regular.woff2").read_bytes()[:4] == b"wOF2"


def test_theme_css_defines_the_palette_and_font():
    css = (WEB / "theme.css").read_text(encoding="utf-8").lower()
    for name, value in PALETTE.items():
        assert re.search(rf"{re.escape(name)}\s*:\s*{value}\b", css), name
    assert "quattrocento sans" in css
    assert "url(" in css and "http" not in css  # nothing off-origin


def test_theme_js_remaps_every_teal_shade():
    js = (WEB / "theme.js").read_text(encoding="utf-8")
    assert "tailwind.config" in js
    for shade in (50, 100, 200, 300, 400, 500, 600, 700, 800, 900):
        assert re.search(rf"\b{shade}\s*:", js), shade
    assert "#321a94" in js.lower()


# The old teal palette: the six theme colours, the other teal and mint literals the
# pages hard-coded, and the rgb() spelling of the primary.
LEGACY = re.compile(
    r"#(006A67|008D8A|004F4C|99D6D3|F4FBF9|E5F5F4"
    r"|004D4A|00897B|00695C|F0FAF9|A7D8D6|F0FDFA|E0F2F1|99F6E4|0D9488|134E4A|5EEAD4)\b"
    r"|rgba?\(\s*0\s*,\s*106\s*,\s*103\b",
    re.I,
)
RUNTIME = "vendor/tailwindcss-3.4.16.js"


def styled_pages(*dirs):
    pages = []
    for d in dirs:
        pages += [p for p in sorted((WEB / d).glob("*.html")) if RUNTIME in p.read_text(encoding="utf-8")]
    return pages


def assert_page_uses_theme(path):
    html = path.read_text(encoding="utf-8")
    up = "../" * (len(path.relative_to(WEB).parts) - 1)
    assert f'<link rel="stylesheet" href="{up}theme.css">' in html, path
    assert f'<link rel="icon" href="{up}assets/favicon.png">' in html, path
    assert html.index(RUNTIME) < html.index(f'<script src="{up}theme.js"></script>'), path
    assert f'src="{up}assets/intelehealth-logo.png"' in html, path
    assert not LEGACY.search(html), path
    assert not re.search(r"--(tsi-primary|background|tsi-dark|tsi-accent)\s*:", html), path


def test_console_and_login_pages_use_the_theme():
    pages = styled_pages(".", "console/setup", "console/admin", "console/dpo")
    assert len(pages) == 21
    for page in pages:
        assert_page_uses_theme(page)
        # The server rewrites this literal to BRAND_NAME; the logo must not replace it.
        assert "TSI DPDP CMS" in page.read_text(encoding="utf-8"), page
    assert not LEGACY.search((WEB / "console/dpo/ropa.js").read_text(encoding="utf-8"))


def test_rights_and_tour_pages_use_the_theme():
    pages = styled_pages("rights", "tour")
    assert len(pages) == 9
    for page in pages:
        assert_page_uses_theme(page)


def test_no_legacy_colour_is_left_under_web():
    for path in WEB.rglob("*"):
        if path.suffix in {".html", ".js", ".css"} and "vendor" not in path.parts:
            assert not LEGACY.search(path.read_text(encoding="utf-8", errors="ignore")), path
