# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Terminal rendering of D-Central's three-sphere particle mark."""

from functools import lru_cache


_COLORS = {
    "o": "#f7951e",
    "s": "#e57c16",
    "p": "#fab058",
    "h": "#fdd3a1",
    "c": "#fbe6cc",
    "w": "#fff5e5",
    "l": "#82736b",
}


# Sampled from the particle mark above the wordmark in
# dcentos/design-handoff/dcent-os-design-system/project/assets/dcentral-logo-wordmark.png.
# Each pair of pixel rows becomes one terminal row. Dots are transparent.
# The charcoal links use a lighter shade for contrast on the splash background.
_BITMAPS = (
    (
        "........................chhhhhc.......",
        "......................cwwchhhhhhh.....",
        ".....................ohccwchhhhhho....",
        "....................oophhhhhhhhhoop...",
        "...................poooopphhhppooooo..",
        "...................ooooooooooooooooo..",
        "..................oooooooooooooooooop.",
        "..................ooooooooooooooooooo.",
        "..................ooooooooooooooooooo.",
        ".................pooooooooooooooooooo.",
        ".................oooooooooooooooooooo.",
        ".................pooooooooooooooooooo.",
        "..................ooooooooooooooooooo.",
        "..................ooooooooooooooooooo.",
        ".....c............pooooooooooooooooop.",
        "..hwwwwc...........ooooooooooooooooo..",
        ".pophhhpo..........pooooooooooooooop..",
        ".ooooooooo..........pooooooooooooop...",
        "oooooooooo...........sooooooooooop....",
        "oooooooooop......c...llsooooooop......",
        "oooooooooo....hwwwchplll.ppppp........",
        ".oooooooool..ohccwchpss...............",
        ".pooooooosllooopphppoop...............",
        "..oooooopllsooooooooooop..............",
        "...ppop...lsoooooooooooo..............",
        "...........ooooooooooooo..............",
        "...........ooooooooooooop.............",
        "...........ooooooooooooo..............",
        "...........ooooooooooooo..............",
        "...........poooooooooooo..............",
        "............ooooooooooo...............",
        "............pooooooooop...............",
        ".............pooooooop................",
        "...............pooop..................",
    ),
    (
        "................chhhhh....",
        "..............ohwchhhcp...",
        ".............poohhhhhpoo..",
        ".............oooooooooooo.",
        "............ooooooooooooo.",
        "............ooooooooooooop",
        "............oooooooooooooo",
        "............oooooooooooooo",
        "............ooooooooooooo.",
        "...ww........oooooooooooo.",
        ".phccp.......ooooooooooo..",
        "poooooo.......ooooooooop..",
        "ooooooo.......lsoooooo....",
        "ooooooo..pwwwhsl..........",
        ".ooooosloophppop..........",
        "..oooplloooooooo..........",
        ".......pooooooooo.........",
        ".......oooooooooo.........",
        ".......pooooooooo.........",
        "........oooooooo..........",
        ".........oooooo...........",
        "..........oooo............",
    ),
    (
        "...........whhh...",
        "..........pchhhp..",
        ".........oooppooo.",
        "........ooooooooop",
        "........oooooooooo",
        "........oooooooooo",
        ".........oooooooop",
        ".hch.....oooooooo.",
        "ooooo.....sooooo..",
        "ooooo..wwplooop...",
        "ooooslohhpo.......",
        "..op.sooooo.......",
        ".....ooooooo......",
        ".....oooooo.......",
        "......ooooo.......",
        ".......ooo........",
    ),
    (
        "........cchh..",
        ".......ophppo.",
        ".......ooooooo",
        "......oooooooo",
        "......oooooooo",
        ".hh....oooooo.",
        "oooo....sooo..",
        "ooos.hcpl.....",
        ".oolsoooo.....",
        "....ooooo.....",
        "....ooooo.....",
        ".....ooo......",
    ),
    (
        "......hhp.",
        ".....ooooo",
        ".....ooooo",
        ".h...ooooo",
        "opo..sooo.",
        "oosopo....",
        "...ooo....",
        "...ooo....",
    ),
)


@lru_cache(maxsize=len(_BITMAPS))
def _half_blocks(bitmap: tuple[str, ...]) -> str:
    rows = []
    for upper, lower in zip(bitmap[::2], bitmap[1::2]):
        cells = []
        for top, bottom in zip(upper, lower):
            foreground = _COLORS.get(top)
            background = _COLORS.get(bottom)
            if foreground and background:
                cells.append(f"[{foreground} on {background}]▀[/]")
            elif foreground:
                cells.append(f"[{foreground}]▀[/]")
            elif background:
                cells.append(f"[{background}]▄[/]")
            else:
                cells.append(" ")
        rows.append("".join(cells))
    return "\n".join(rows)


def particle_splash_logo(columns: int, rows: int) -> str:
    """Return the largest particle mark that fits the allotted cells."""
    for bitmap in _BITMAPS:
        if len(bitmap[0]) <= columns and len(bitmap) // 2 <= rows:
            return _half_blocks(bitmap)
    return "D-CENTRAL"
