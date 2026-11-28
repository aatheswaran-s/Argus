"""Design-system integrity (S7 Phase 4).

Icon set (#13) and the theme values the server will accept (#7).


Argus renders icons by masking a Lucide SVG through the `bi-*` class names the
app already used, so the swap away from the Bootstrap Icons webfont did not
touch 14 template/component files. See `frontend/static/vendor/lucide/lucide.css`.

That indirection is what these tests guard: an icon added to a template with no
entry in the generated stylesheet renders as *nothing at all* — a blank gap with
correct layout, easy to miss in review and invisible to every other test.
"""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CSS = ROOT / "frontend" / "static" / "vendor" / "lucide" / "lucide.css"
BUILDER = ROOT / "scripts" / "build_icons.py"

sys.path.insert(0, str(ROOT / "scripts"))
import build_icons  # noqa: E402


def _css() -> str:
    return CSS.read_text(encoding="utf-8")


class TestStylesheet:
    def test_stylesheet_exists(self):
        assert CSS.exists(), "run: python scripts/build_icons.py"

    def test_every_used_icon_has_a_rule(self):
        """The core guarantee: nothing referenced renders blank."""
        css = _css()
        missing = sorted(
            name for name in build_icons.used_icons()
            if name != "bi-" and f".{name} {{" not in css
        )
        assert not missing, (
            f"{len(missing)} icon(s) used in the app with no rule in lucide.css "
            f"— these render as empty gaps: {missing}"
        )

    def test_every_mapped_icon_has_a_rule(self):
        css = _css()
        missing = sorted(n for n in build_icons.MAP if f".{n} {{" not in css)
        assert not missing, f"mapped but not generated: {missing} (re-run build_icons.py)"

    def test_stroke_colour_is_encoded_exactly_once(self):
        """Regression: '%2523' — a double-encoded '#'.

        Pre-escaping the stroke colour in the Python source and then running it
        through quote() produced an invalid colour. Every icon still had a
        mask-image and a correct box, so it laid out normally and rendered
        completely invisible. Presence-of-mask assertions passed throughout.
        """
        css = _css()
        assert "%2523" not in css, "stroke colour double-encoded; icons will be invisible"
        # Twice per icon: the -webkit- prefixed property and the standard one.
        assert css.count("stroke='%23000'") == 2 * len(build_icons.MAP)

    def test_uniform_stroke_width(self):
        """One weight across the set is the whole point of the phase."""
        widths = set(re.findall(r"stroke-width='([\d.]+)'", _css()))
        assert widths == {build_icons.STROKE}, f"mixed stroke widths: {widths}"

    def test_no_bootstrap_icons_font_remains(self):
        vendor = ROOT / "frontend" / "static" / "vendor"
        assert not (vendor / "bootstrap-icons").exists(), \
            "the Bootstrap Icons webfont should have been deleted in S7 P4 #13"

    def test_templates_do_not_link_the_old_font(self):
        for tpl in (ROOT / "frontend" / "templates").rglob("*.html"):
            assert "bootstrap-icons" not in tpl.read_text(encoding="utf-8"), \
                f"{tpl.relative_to(ROOT)} still links the removed icon font"


class TestMapping:
    def test_check_mode_passes(self):
        """`build_icons.py --check` is the contributor-facing gate."""
        result = subprocess.run(
            [sys.executable, str(BUILDER), "--check"],
            capture_output=True, text=True, cwd=ROOT,
        )
        assert result.returncode == 0, result.stderr

    def test_no_unmapped_icons_in_app(self):
        unmapped = sorted(set(build_icons.used_icons()) - set(build_icons.MAP) - {"bi-"})
        assert not unmapped, (
            f"add these to MAP in scripts/build_icons.py, then re-run it: {unmapped}"
        )

    @pytest.mark.skipif(not build_icons.ICONS.exists(),
                        reason="lucide-static not installed (npm --prefix frontend/graph install)")
    def test_mapped_names_exist_upstream(self):
        """Guards typos and icons renamed by an upstream Lucide bump."""
        bad = sorted(
            f"{bi} -> {lucide}"
            for bi, lucide in build_icons.MAP.items()
            if not (build_icons.ICONS / f"{lucide}.svg").exists()
        )
        assert not bad, f"no such Lucide icon: {bad}"


class TestGeneratorIsReproducible:
    @pytest.mark.skipif(not build_icons.ICONS.exists(),
                        reason="lucide-static not installed")
    def test_committed_css_matches_a_fresh_render(self):
        """The stylesheet is generated, so a hand-edit is a bug.

        Also catches a stale commit: editing MAP without re-running the builder.
        """
        fresh = build_icons.render()
        committed = _css()
        _, sep, body = committed.partition(build_icons.SENTINEL)
        assert sep, "sentinel missing from lucide.css"
        assert (build_icons.SENTINEL + body).strip() == fresh.strip(), \
            "lucide.css is out of date — re-run: python scripts/build_icons.py"

    @pytest.mark.skipif(not build_icons.ICONS.exists(),
                        reason="lucide-static not installed")
    def test_multi_element_icons_survive_extraction(self):
        """Lucide icons are often several elements, not one path.

        The first cut of this generator stored a single hand-written `d` per
        icon; `radar` is eight elements including a circle, so it came out as a
        different picture that still rendered cleanly. Reading the real file is
        what keeps "this is Lucide" true.
        """
        radar = build_icons.inner_svg("radar")
        assert radar.count("<path") >= 5
        assert "<circle" in radar


# ---------------------------------------------------------------------------
# Theme (S7 P4 #7) — "System" removed, light + dark only
# ---------------------------------------------------------------------------

class TestThemeValues:
    def test_only_light_and_dark_are_valid(self):
        from backend.app import _VALID_THEMES
        assert _VALID_THEMES == frozenset({"light", "dark"})

    def test_system_is_no_longer_accepted(self):
        """A stale cookie must not put `system` back into the <html> tag.

        It falls through to 'light' server-side; base.html then resolves it
        against the OS and rewrites the cookie, so the operator keeps whatever
        palette they were already looking at. That half is browser behaviour
        and is covered by audit_theme.py sections 8 and 8b.
        """
        from backend.app import _VALID_THEMES
        assert "system" not in _VALID_THEMES

    def test_no_stylesheet_rule_targets_the_removed_theme(self):
        """Comments may still explain the removal; selectors may not exist.

        Stripping /* … */ first rather than filtering line-by-line: the
        explanatory comments wrap, so a continuation line mentioning the old
        selector does not start with a comment marker.
        """
        css = (ROOT / "frontend" / "static" / "css" / "app.css").read_text(encoding="utf-8")
        code = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
        assert 'data-theme="system"' not in code, "dead System-theme selectors remain"

    def test_toggle_has_two_icons(self):
        """Three would mean the System glyph outlived its theme."""
        base = (ROOT / "frontend" / "templates" / "base.html").read_text(encoding="utf-8")
        block = base.split('id="themeToggle"', 1)[1].split("</button>", 1)[0]
        # Count the <i> elements, not class occurrences: each icon carries both
        # `theme-icon` and a `theme-icon-<name>` modifier.
        assert block.count("<i ") == 2, f"expected exactly light + dark icons: {block}"
        assert "theme-icon-system" not in block

    def test_migration_runs_before_first_paint(self):
        """It must be inline in <head>, not in app.js.

        app.js loads at the end of <body>; by then a System-on-dark-OS operator
        has already been shown a light frame, which is the flash the cookie
        mechanism exists to prevent.
        """
        base = (ROOT / "frontend" / "templates" / "base.html").read_text(encoding="utf-8")
        head = base.split("</head>", 1)[0]
        assert "argus_theme=system" in head, \
            "the stale-cookie migration must be inline in <head>"

    def test_migration_also_covers_the_auth_screens(self):
        """Login can be the first page a stale cookie loads."""
        auth = (ROOT / "frontend" / "templates" / "auth" / "base_auth.html").read_text(encoding="utf-8")
        assert "argus_theme=system" in auth

    def test_app_js_no_longer_follows_the_os(self):
        """The theme is an explicit choice now.

        A prefers-color-scheme listener would restyle a tab whose operator
        deliberately picked the other palette.
        """
        js = (ROOT / "frontend" / "static" / "js" / "app.js").read_text(encoding="utf-8")
        live = [
            line for line in js.splitlines()
            if "matchMedia" in line and not line.lstrip().startswith("//")
        ]
        assert not live, f"app.js still watches the OS preference: {live}"
