"""The SVG map export must produce a file a browser will actually open.

**The bug this exists for.** `Graph.jsx`'s `exportSvg` composed each node by
taking the finished single-glyph document from `nodeIconSvg` — which already
carries `width`, `height` and `viewBox` — and prepending placement attributes
to it with a regex:

    glyph.replace(/^<svg /, "<svg x='..' y='..' width='..' viewBox='..' ")

The result was `<svg x y width height viewBox xmlns width height viewBox>`:
every attribute written twice. A duplicate attribute is a *fatal* error in XML,
not a warning, so browsers refused the whole document —

    error on line 1 at column 772: Attribute width redefined

— and rendered only the fragment before the first glyph. Every SVG the app had
ever exported was unopenable, and nothing caught it because no test opened one.

The fix removes the class of bug rather than the instance: `nodeIconInner`
returns the glyph's *contents*, which the export places with a `<g transform>`.
There is no second `<svg>` element, so there is nothing left to collide.

These tests read the sources rather than executing the bundle, so they run in
the normal suite with no browser and no npm install. They assert the two
properties that were violated — no duplicate attributes, and no nested `<svg>`
in the export path — by rebuilding the export's markup in Python from the same
shapes the JS emits.
"""
import re
import xml.dom.minidom
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
GRAPH_SRC = ROOT / "frontend" / "graph" / "src"
ICONS_JS = GRAPH_SRC / "icons.js"
GRAPH_JSX = GRAPH_SRC / "Graph.jsx"


def _icons() -> str:
    return ICONS_JS.read_text(encoding="utf-8")


def _graph() -> str:
    return GRAPH_JSX.read_text(encoding="utf-8")


class TestExportSource:
    """Guards on the export's source, at the seam where the bug lived."""

    def test_export_does_not_prepend_attributes_to_a_finished_svg(self):
        """The regex that produced the duplicate attributes must stay gone.

        This is the literal defect. Any reintroduction of a `replace` against
        a leading `<svg ` is re-adding attributes to an element that already
        has them.
        """
        src = _graph()
        assert "replace(/^<svg" not in src.replace(" ", ""), (
            "exportSvg is prepending attributes onto an already-complete <svg> "
            "element again — this is what emitted duplicate width/height/"
            "viewBox and made every exported map unopenable."
        )

    def test_export_places_glyphs_with_a_transform(self):
        """Placement is geometry on a <g>, not attributes on a nested <svg>."""
        src = _graph()
        assert "nodeIconInner(" in src, (
            "exportSvg should compose glyph CONTENTS via nodeIconInner; using "
            "the standalone nodeIconSvg reintroduces a nested <svg>."
        )
        assert re.search(r"translate\(\$\{[^}]+\}\s+\$\{[^}]+\}\)\s*scale\(", src), (
            "glyphs should be positioned with translate()+scale() on a <g>"
        )

    def test_export_emits_an_xml_prolog(self):
        """The file is opened from disk, where it is parsed as XML."""
        assert "<?xml version=" in _graph()

    def test_export_escapes_quotes(self):
        """Escaped values land inside double-quoted attributes, not just text.

        A device name is operator-influenced (it comes off the network), and
        the label goes into the document. Escaping only `&<>` leaves a `"` able
        to terminate an attribute and corrupt the file — the same fatal-parse
        class as the duplicate attribute.
        """
        src = _graph()
        esc = src[src.index("const esc ="):src.index("const esc =") + 400]
        for entity in ("&amp;", "&lt;", "&gt;", "&quot;"):
            assert entity in esc, f"esc() does not produce {entity}"


class TestIconApi:
    """`nodeIconInner` is the seam the fix introduced; keep its contract."""

    def test_inner_is_exported(self):
        assert re.search(r"export function nodeIconInner\(", _icons())

    def test_inner_emits_no_svg_element(self):
        """Its whole purpose is being embeddable without a wrapper."""
        src = _icons()
        body = src[src.index("export function nodeIconInner("):]
        body = body[:body.index("\n}\n")]
        assert "<svg" not in body, (
            "nodeIconInner must return the glyph CONTENTS only — emitting an "
            "<svg> here puts the collision straight back."
        )

    def test_standalone_generator_still_wraps(self):
        """The legend and the PNG export still need a complete document."""
        src = _icons()
        body = src[src.index("export function nodeIconSvg("):]
        body = body[:body.index("\n}\n")]
        assert "<svg" in body and "</svg>" in body

    def test_filter_id_can_be_disambiguated(self):
        """Many glyphs share one exported document, so ids must not collide."""
        assert "idSuffix" in _icons(), (
            "nodeIconInner needs an id suffix: two nodes whose filter ids "
            "collide both resolve to whichever <filter> is defined first."
        )


def _build_export_svg(devices):
    """Recompose the export's markup exactly as `exportSvg` does.

    Mirrors the JS so the *shape* of the output can be parsed here. If the JS
    changes shape, the source guards above are what fail.
    """
    ICON_CANVAS, NODE_SIZE = 40, 40
    scale = NODE_SIZE / ICON_CANVAS

    def esc(s):
        return (
            str("" if s is None else s)
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;")
        )

    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<svg xmlns="http://www.w3.org/2000/svg" width="600" height="240" '
        'viewBox="0 0 600 240">',
        '<rect x="0" y="0" width="600" height="240" fill="%s"/>' % esc("#0F141A"),
    ]
    for i, d in enumerate(devices):
        x, y = i * 90, 20
        # The glyph body, with a per-node filter id — the two properties the
        # real nodeIconInner provides.
        inner = (
            f"<defs><filter id='s{i}_{i}' x='-40%' y='-40%' width='180%' "
            f"height='180%'><feDropShadow dx='0' dy='1' stdDeviation='1' "
            f"flood-color='#0f172a' flood-opacity='0.3'/></filter></defs>"
            f"<g transform='translate(8,8)' stroke='#dc2626' stroke-width='2' "
            f"fill='none' filter='url(#s{i}_{i})'><path d='M2 2h20'/></g>"
        )
        dim = ' opacity="0.55"' if d.get("quiet") else ""
        parts.append(
            f'<g{dim} transform="translate({x} {y}) scale({scale})">{inner}</g>'
        )
        parts.append(
            f'<text x="{x + NODE_SIZE / 2}" y="{y + NODE_SIZE + 2}" '
            f'text-anchor="middle" dominant-baseline="hanging" '
            f'font-family="Inter, system-ui, sans-serif" font-size="10" '
            f'fill="{esc("#E6EDF3")}"{dim}>{esc(d.get("name") or d["ip"])}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


DEVICES = [
    {"ip": "192.168.0.1", "name": "router"},
    {"ip": "192.168.0.203", "name": "this-pc"},
    {"ip": "192.168.0.55", "name": "phone", "quiet": True},
    # Hostile label: raw XML metacharacters and both quote styles.
    {"ip": "192.168.0.7", "name": 'Bob\'s <b>"NAS"</b> & co'},
]


class TestComposedDocument:
    """The composed document must survive a real XML parser."""

    def test_parses_as_xml(self):
        """The check the browser performs, and the one that used to fail."""
        svg = _build_export_svg(DEVICES)
        xml.dom.minidom.parseString(svg)  # raises on a duplicate attribute

    def test_no_tag_repeats_an_attribute(self):
        svg = _build_export_svg(DEVICES)
        for tag in re.findall(r"<[a-zA-Z][^>]*>", svg):
            names = re.findall(r"[\s<]([a-zA-Z:-]+)\s*=", tag)
            assert len(names) == len(set(names)), (
                f"duplicate attribute in: {tag[:90]}"
            )

    def test_exactly_one_svg_element(self):
        """Nesting is where the duplicated attributes came from."""
        svg = _build_export_svg(DEVICES)
        assert len(re.findall(r"<svg[\s>]", svg)) == 1

    def test_filter_ids_are_unique_and_resolve(self):
        svg = _build_export_svg(DEVICES)
        ids = re.findall(r"<filter id='([^']+)'", svg)
        assert len(ids) == len(set(ids)), "two nodes share a filter id"
        for ref in re.findall(r"filter='url\(#([^)]+)\)'", svg):
            assert ref in ids, f"dangling filter reference {ref}"

    def test_a_hostile_label_cannot_break_the_document(self):
        """Quotes and angle brackets in a device name stay inert."""
        svg = _build_export_svg(DEVICES)
        xml.dom.minidom.parseString(svg)
        assert "<b>" not in svg

    def test_the_old_composition_really_was_broken(self):
        """Proves these tests would have caught the shipped bug.

        A guard that passes against the defect it names is worth nothing, so
        this reconstructs the old prepend and asserts the parser rejects it.
        """
        glyph = (
            "<svg xmlns='http://www.w3.org/2000/svg' width='40' height='40' "
            "viewBox='0 0 40 40' fill='none'><g/></svg>"
        )
        placed = glyph.replace(
            "<svg ",
            "<svg x='0' y='0' width='40' height='40' viewBox='0 0 40 40' ",
            1,
        )
        broken = (
            '<svg xmlns="http://www.w3.org/2000/svg" width="600" height="240">'
            f"{placed}</svg>"
        )
        with pytest.raises(Exception):
            xml.dom.minidom.parseString(broken)
