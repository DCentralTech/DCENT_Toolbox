# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Visual-effects widgets for the DCENT_OS Toolbox TUI.

Four pieces port the web reference's keygen aesthetic into the terminal:

* :class:`BounceScroller` — a classic demoscene bouncing sine-wave text
  scroller; replaces the removed DOOM-fire background. Scrolls at ~11 fps;
  renders only ``height`` rows, so per-frame terminal write cost is minimal.
* :func:`apply_scanlines` — render-time helper that dims every odd line
  of a Rich ``Text`` to simulate a CRT scanline pattern.
* :func:`render_rainbow` / :class:`RainbowHueTicker` — rainbow-cycled
  border characters; mirrors the CSS ``hsl(var(--hue), 100%, 62%)``
  ``--hue`` keyframe at ~33 Hz.
* :class:`WaveText` — per-character shimmer (cyan → white → cyan, 70 ms
  per-char phase, 1.4 s cycle) for banner subtitles.

Import paths::

    from dcent_toolbox.tui.fx import (
        BounceScroller,
        apply_scanlines,
        render_rainbow,
        RainbowHueTicker,
        BORDER_CHARS,
        WaveText,
        build_wave_text,
    )
"""

from __future__ import annotations

from .bounce_scroll import (
    TICK_INTERVAL_S as BOUNCE_SCROLL_TICK_INTERVAL_S,
    BounceScroller,
)
from .decode_chars import (
    DEFAULT_CHARSET as DECODE_DEFAULT_CHARSET,
    DEFAULT_TICKS_PER_CHAR as DECODE_DEFAULT_TICKS_PER_CHAR,
    TICK_INTERVAL_S as DECODE_TICK_INTERVAL_S,
    DecodeChars,
    DecodeComplete,
    decode_text,
)
from .rainbow_border import (
    BORDER_CHARS,
    DEFAULT_TICK_INTERVAL_S as RAINBOW_TICK_INTERVAL_S,
    RainbowHueTicker,
    render_rainbow,
)
from .raster_bars import (
    DEFAULT_BAND_COUNT as RASTER_DEFAULT_BAND_COUNT,
    TICK_INTERVAL_S as RASTER_TICK_INTERVAL_S,
    RasterBars,
    compute_bands,
)
from .scanlines import apply_scanlines
from .wave_text import (
    TICK_INTERVAL_S as WAVE_TICK_INTERVAL_S,
    WaveText,
    build_wave_text,
)

__all__ = [
    # bounce scroller
    "BounceScroller",
    "BOUNCE_SCROLL_TICK_INTERVAL_S",
    # decode chars (rolling-cipher reveal)
    "DecodeChars",
    "DecodeComplete",
    "decode_text",
    "DECODE_DEFAULT_CHARSET",
    "DECODE_DEFAULT_TICKS_PER_CHAR",
    "DECODE_TICK_INTERVAL_S",
    # scanlines
    "apply_scanlines",
    # rainbow border
    "BORDER_CHARS",
    "RainbowHueTicker",
    "render_rainbow",
    "RAINBOW_TICK_INTERVAL_S",
    # raster bars (Amiga copperbar backdrop — cheap doom-fire replacement)
    "RasterBars",
    "compute_bands",
    "RASTER_DEFAULT_BAND_COUNT",
    "RASTER_TICK_INTERVAL_S",
    # wave text
    "WaveText",
    "build_wave_text",
    "WAVE_TICK_INTERVAL_S",
]
