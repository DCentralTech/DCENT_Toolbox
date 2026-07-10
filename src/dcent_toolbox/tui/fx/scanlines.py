# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CRT scanline effect.

Approach chosen — *in-render brightness halving on odd rows*.

The web reference uses a fixed-position ``repeating-linear-gradient`` with
``mix-blend-mode: multiply`` over the entire viewport. The terminal has no
sub-cell pixel grid, no alpha blending, and no transparent overlays; the
closest faithful translation is to dim every odd terminal row in-place at
render time.

For text content (status bars, boxes etc.), this module exposes
:func:`apply_scanlines` which walks a
``rich.text.Text`` line-by-line and halves the brightness of foreground /
background colours on odd lines.

We did consider a separate ``ScanlineOverlay`` Static widget on a higher
Textual layer; Textual layers don't support transparency or blend modes
the way the HTML overlay does, so any overlay would either occlude the
fire below or be a no-op. In-render dimming gives the correct CRT feel
without that layout ambiguity.
"""

from __future__ import annotations

from rich.color import Color
from rich.style import Style
from rich.text import Text


def _dim_color(color: Color | None) -> Color | None:
    """Halve the brightness of a Rich ``Color``.

    Falls back to returning ``color`` unchanged if the colour can't be
    resolved to an RGB triple (named/default colours, indexed ANSI
    colours treated abstractly by Rich).
    """
    if color is None:
        return None
    try:
        triplet = color.get_truecolor(foreground=True)
    except Exception:
        return color
    if triplet is None:
        return color
    return Color.from_rgb(triplet.red // 2, triplet.green // 2, triplet.blue // 2)


def _dim_style(style: Style | None) -> Style:
    if style is None:
        return Style()
    new_fg = _dim_color(style.color)
    new_bg = _dim_color(style.bgcolor)
    return style + Style(color=new_fg, bgcolor=new_bg)


def _dim_line(line: Text) -> Text:
    """Return a dimmed copy of a single-line ``Text``."""
    plain = line.plain
    dimmed = Text(plain, style=_dim_style(_to_style(line.style)))
    # Walk spans in order, applying the dim transform to each.
    for span in line.spans:
        dimmed.stylize(_dim_style(_to_style(span.style)), span.start, span.end)
    return dimmed


def _to_style(style_or_str: object) -> Style:
    if isinstance(style_or_str, Style):
        return style_or_str
    if not style_or_str:
        return Style()
    try:
        return Style.parse(str(style_or_str))
    except Exception:
        return Style()


def apply_scanlines(text: Text) -> Text:
    """Return a copy of ``text`` with every odd line dimmed to 50% brightness.

    Lines are 0-indexed; line 0 stays bright, line 1 is dimmed, line 2
    stays bright, and so on — matching a 2-px-bright / 1-px-dim repeating
    gradient at typical terminal cell heights.

    Notes
    -----
    This is a render-time helper for static content (status bars, log
    panels). Full-screen overlays are deliberately avoided because
    terminal layers do not provide browser-style alpha blending.
    """
    lines = text.split(allow_blank=True)
    out = Text(no_wrap=text.no_wrap, overflow=text.overflow)
    for idx, line in enumerate(lines):
        if idx % 2 == 1:
            out.append(_dim_line(line))
        else:
            out.append(line.copy())
        if idx != len(lines) - 1:
            out.append("\n")
    return out
