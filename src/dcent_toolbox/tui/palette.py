# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical DCENT_TOOLBOX scene palette — the locked 16-entry DAC.

The ``tui.tcss`` header documented a 10-name palette as a *comment* while
~150 raw hex literals were copy-pasted by hand and already drifting
(4 undocumented near-blacks + a sixth green). This module makes the
palette a **real token system**: one definition, never a raw hex again.

Everything else in the toolbox sources its colour from here:

* ``tui.tcss`` declares ``$dcent-*`` Textual CSS variables from
  :func:`tcss_variable_block` (the committed truecolor block is
  pixel-identical to what shipped — this is a token *refactor*, not a
  re-theme; :func:`assert_tcss_in_sync` regression-pins that).
* ``cli/banner.py`` maps its Rich ANSI-16 colour names onto the same
  DAC via :func:`banner_style` so the boot banner → TUI handoff is
  chromatically continuous (same green in both contexts).

NO_COLOR resolver:
:func:`resolve_mode` returns ``truecolor`` / ``ansi16`` / ``mono``
keyed off ``NO_COLOR`` + ``DCENT_TUI_PALETTE`` + the detected colour
system.  Each mode has a *curated* token map (a hand-picked legible
downgrade — never the down-sampler's guess, never an unreadable
monochrome soup).  ``--no-fx`` parks animation; ``NO_COLOR`` is the
orthogonal colour switch — both compose, neither crashes.

App-wiring seam (one line, owned by app.py):
``DcentToolboxTUI`` can adopt the curated fallback with::

    from dcent_toolbox.tui import palette
    _MODE = palette.apply_color_system_env()           # pins TEXTUAL_COLOR_SYSTEM
    if _MODE != "truecolor":
        _src = Path(__file__).with_name("tui.tcss").read_text("utf-8")
        DcentToolboxTUI.CSS = palette.build_tcss(_src, _MODE)

This module ships the complete, tested engine covering ``tui.tcss``
tokenisation, ``banner.py`` reconcile, and the ``TEXTUAL_COLOR_SYSTEM``
env bridge.  The single ``app.py`` line above is the documented,
additive wiring point.

Brand-vs-scene isolation is **preserved**: ``$dcent-brand-orange`` /
``$dcent-bond`` are the ParticlesLogo brand mark and are LOCKED — they
are listed here for completeness and never folded into the scene-neon
tokens.
"""

from __future__ import annotations

import os
from typing import Mapping, NamedTuple

__all__ = [
    "PaletteEntry",
    "DAC",
    "TOKENS",
    "SURFACE_ALPHA",
    "PALETTE_MODES",
    "resolve_mode",
    "token_map",
    "tcss_variable_block",
    "build_tcss",
    "assert_tcss_in_sync",
    "banner_style",
    "color_system_for_mode",
    "apply_color_system_env",
]


class PaletteEntry(NamedTuple):
    """One DAC slot: ``token`` | ``hex`` | ``ansi16`` | ``mono`` | role.

    ``hex`` is the canonical truecolor value (what ships today — do not
    change it; that would re-theme the default path).  ``ansi16`` /
    ``mono`` are the *curated* low-chroma / monochrome fallbacks for the
    NO_COLOR resolver (legible by hand, not by down-sampler).

    ``ansi16`` is stored as the **Rich** ANSI-16 colour name
    (``bright_green``, ``yellow``, …) because the CLI banner speaks
    Rich; :func:`_textual_ansi` mechanically derives the **Textual**
    CSS spelling (``ansi_bright_green``) for the tcss block.  One
    canonical ANSI choice, two valid spellings — no second source of
    truth.
    """

    token: str
    hex: str
    ansi16: str
    mono: str
    role: str
    locked: bool = False


# ---------------------------------------------------------------------------
# The locked 16-entry DAC.
#
# 13 functional + 1 brand + 1 bond + (1 reserved slot kept by the dim
# tier) = a real scene DAC.  Hex values are EXACTLY what ``tui.tcss``
# shipped before tokenisation, so the default truecolor path is pixel-identical.
# The two
# LOCKED rows (brand-orange + bond) are the ParticlesLogo contract —
# listed for completeness, NEVER modified, NEVER referenced by scene
# chrome.
#
# Curated downgrades:
#   ansi16 — Rich 16-colour names mapped so the scene survives an
#            xterm/NO_COLOR session with semantics intact
#            (green=ok, amber=warn, red=danger, magenta=accent,
#            cyan=info) instead of the neon collapsing to mush.
#   mono   — bold/normal greyscale on black: every functional colour
#            becomes white or grey; emphasis carries via the tcss
#            text-style (bold) the rules already set.  Brand orange
#            stays a dim mono so the logo silhouette still reads.
# ---------------------------------------------------------------------------

DAC: tuple[PaletteEntry, ...] = (
    # token              hex        ansi16          mono       role
    PaletteEntry("dcent-bg",          "#04060a", "black",          "#000000",
                 "screen fill (near-black)"),
    PaletteEntry("dcent-chrome",      "#080c10", "black",          "#0a0a0a",
                 "title/footer/header bg"),
    PaletteEntry("dcent-panel-deep",  "#060a0e", "black",          "#060606",
                 "inset body bg (overview)"),
    PaletteEntry("dcent-select-bg",   "#003344", "blue",           "#202020",
                 "row-cursor / selected bg"),
    PaletteEntry("dcent-hover-bg",    "#001a22", "blue",           "#161616",
                 "row-hover bg"),
    PaletteEntry("dcent-green",       "#39ff14", "bright_green",   "#f0f0f0",
                 "read-risk / OK / safe / brand-scene primary"),
    PaletteEntry("dcent-green-dim",   "#b8e6b8", "green",          "#c8c8c8",
                 "readable body text on dark"),
    PaletteEntry("dcent-cyan",        "#1ff0ff", "bright_cyan",    "#e8e8e8",
                 "info / selection / devices / detail"),
    PaletteEntry("dcent-magenta",     "#ff2bd6", "bright_magenta", "#ffffff",
                 "lab-risk / accepted-share / pool accent"),
    PaletteEntry("dcent-amber",       "#ffb000", "yellow",         "#d0d0d0",
                 "write-risk / warn / chrome accent / boot"),
    PaletteEntry("dcent-yellow",      "#ffd000", "bright_yellow",  "#dcdcdc",
                 "write-risk inline markup tags only"),
    PaletteEntry("dcent-red",         "#ff4444", "bright_red",     "#ffffff",
                 "destructive / danger / error"),
    PaletteEntry("dcent-white",       "#e8fffb", "bright_white",   "#ffffff",
                 "primary body text / peak highlight"),
    PaletteEntry("dcent-dim",         "#5a6a72", "bright_black",   "#7a7a7a",
                 "disabled / secondary / list border"),
    # ----- LOCKED brand contract (ParticlesLogo only) -----
    PaletteEntry("dcent-brand-orange", "#F08020", "yellow",        "#9a9a9a",
                 "D-Central brand ONLY — ParticlesLogo spheres",
                 locked=True),
    PaletteEntry("dcent-bond",         "#0d0d0d", "black",         "#0d0d0d",
                 "ParticlesLogo bonds", locked=True),
)

# Token -> entry, in declaration order.
TOKENS: dict[str, PaletteEntry] = {e.token: e for e in DAC}


# ---------------------------------------------------------------------------
# Surface-alpha tokens — translucent panel fills + modal scrims.
#
# These are NOT part of the 16-entry DAC: they are *translucent*
# near-black surfaces, not scene chrome colours.  They are listed
# separately so tokenising the stylesheet leaves ZERO raw literals
# while keeping the DAC at exactly 16.
# They are mode-invariant by construction — an alpha tint over the
# near-black bg reads correctly in truecolor / ansi16 / mono alike, and
# the rgb channels here are deliberately distinct from $dcent-bg
# (e.g. the cyan panel is (2,6,10), the amber panel (10,6,2)); folding
# them into a DAC token would SHIFT pixels, which the no-re-theme
# contract forbids.  Same value in every mode → no curated variants.
# ---------------------------------------------------------------------------

SURFACE_ALPHA: dict[str, str] = {
    "dcent-panel":       "rgba(4, 8, 14, 0.82)",   # generic .box fill
    "dcent-panel-cyan":  "rgba(2, 6, 10, 0.85)",   # devices / install body
    "dcent-panel-amber": "rgba(10, 6, 2, 0.85)",   # log / output panel
    "dcent-scrim-72":    "rgba(0, 0, 0, 0.72)",    # light modal backdrop
    "dcent-scrim-80":    "rgba(0, 0, 0, 0.80)",    # heavy modal backdrop
}

PALETTE_MODES: tuple[str, ...] = ("truecolor", "ansi16", "mono")


def _textual_ansi(rich_name: str) -> str:
    """Rich ANSI-16 name -> the Textual-CSS spelling.

    Rich/banner says ``bright_green``; Textual CSS wants
    ``ansi_bright_green``.  The mapping is purely "prefix with
    ``ansi_``" for the 16 standard names — one canonical ANSI choice,
    two valid spellings (no divergent source of truth).
    """
    name = rich_name.strip()
    if name.startswith("ansi_") or name.startswith("#"):
        return name
    return f"ansi_{name}"


# ---------------------------------------------------------------------------
# Mode resolution — the NO_COLOR resolver.
# ---------------------------------------------------------------------------

def resolve_mode(
    env: Mapping[str, str] | None = None,
    *,
    color_system: str | None = None,
) -> str:
    """Resolve the palette mode for the current terminal/env.

    Resolution order (first hit wins):

    1. ``DCENT_TUI_PALETTE=truecolor|ansi16|mono`` — explicit operator
       override (the Amiga OCS/AGA switch).  ``NO_COLOR`` still forces a
       no-truecolor floor (an operator asking for no colour and pinning
       ``truecolor`` gets ``ansi16``, never neon).
    2. ``NO_COLOR`` set & non-empty → ``mono`` (the de-facto
       cross-tool "I cannot/do not want colour" contract — honour it
       fully, the way the spec intends).
    3. Detected colour system (``color_system`` arg, else
       ``TEXTUAL_COLOR_SYSTEM``): ``truecolor`` → ``truecolor``;
       ``standard``/``256`` → ``ansi16``; ``none`` → ``mono``.
    4. Default → ``truecolor`` (today's keygen look, unchanged).
    """
    env = env if env is not None else os.environ

    no_color = bool(env.get("NO_COLOR"))

    override = (env.get("DCENT_TUI_PALETTE") or "").strip().lower()
    if override in PALETTE_MODES:
        if no_color and override == "truecolor":
            # NO_COLOR is a floor: never emit truecolor neon even if the
            # operator pinned it. Degrade to the curated ansi16 map.
            return "ansi16"
        return override

    if no_color:
        return "mono"

    cs = color_system
    if cs is None:
        cs = (env.get("TEXTUAL_COLOR_SYSTEM") or "auto").strip().lower()
    if cs == "truecolor":
        return "truecolor"
    if cs in ("standard", "256"):
        return "ansi16"
    if cs in ("none", "nocolor", "no-color"):
        return "mono"
    return "truecolor"


def token_map(mode: str = "truecolor", *, dialect: str = "tcss") -> dict[str, str]:
    """Return ``{token: value}`` for *mode*.

    ``truecolor`` → the canonical hexes (pixel-identical default).
    ``ansi16`` → curated ANSI-16: Textual-CSS spelling
    (``ansi_bright_green``) when ``dialect="tcss"`` (default), Rich
    spelling (``bright_green``) when ``dialect="rich"``.
    ``mono`` → curated bold/grey-on-black hexes.

    The two LOCKED brand rows always keep their *mode-appropriate*
    value (orange stays orange in truecolor; a legible mono-grey in
    mono so the logo silhouette never vanishes) — but they are never
    pulled into the scene-neon tokens.
    """
    if mode not in PALETTE_MODES:
        raise ValueError(
            f"unknown palette mode {mode!r}; expected one of {PALETTE_MODES}"
        )
    out: dict[str, str] = {}
    for e in DAC:
        if mode == "truecolor":
            out[e.token] = e.hex
        elif mode == "ansi16":
            out[e.token] = (
                e.ansi16 if dialect == "rich" else _textual_ansi(e.ansi16)
            )
        else:  # mono
            out[e.token] = e.mono
    return out


# ---------------------------------------------------------------------------
# tcss generation — single source of truth for the $dcent-* block.
# ---------------------------------------------------------------------------

_TCSS_BEGIN = "/* >>> DCENT-DAC-TOKENS (generated from tui/palette.py) >>> */"
_TCSS_END = "/* <<< DCENT-DAC-TOKENS <<< */"


def tcss_variable_block(mode: str = "truecolor") -> str:
    """Return the ``$dcent-*: <value>;`` declaration block for *mode*.

    Wrapped in machine-managed sentinels so :func:`assert_tcss_in_sync`
    can regression-pin "the committed truecolor block == what this
    module generates" — that is the contract that makes the token
    refactor provably pixel-identical.
    """
    vals = token_map(mode)
    lines = [_TCSS_BEGIN]
    lines.append(
        f"/* Canonical {mode} DAC - edit tui/palette.py::DAC, never raw hex. */"
    )
    # Textual requires EXACTLY `$name: value;` — no space before the
    # colon (the tokenizer rejects aligned padding). No column align.
    for e in DAC:
        v = vals[e.token]
        tag = "  /* LOCKED brand */" if e.locked else ""
        lines.append(f"${e.token}: {v};{tag}")
    lines.append(
        "/* Translucent surfaces (not DAC; mode-invariant alpha tints). */"
    )
    for tok, val in SURFACE_ALPHA.items():
        lines.append(f"${tok}: {val};")
    lines.append(_TCSS_END)
    return "\n".join(lines)


def build_tcss(body: str, mode: str = "truecolor") -> str:
    """Splice the *mode* token block into *body* at the sentinels.

    *body* is the full ``tui.tcss`` text.  Returns a copy with the
    region between the sentinels replaced by ``tcss_variable_block(mode)``.
    Used by the NO_COLOR resolver to produce an ``ansi16``/``mono``
    stylesheet from the committed truecolor file without re-editing it.
    """
    start = body.find(_TCSS_BEGIN)
    end = body.find(_TCSS_END)
    if start == -1 or end == -1:
        raise ValueError("DCENT-DAC-TOKENS sentinels not found in tcss body")
    end += len(_TCSS_END)
    return body[:start] + tcss_variable_block(mode) + body[end:]


def assert_tcss_in_sync(body: str) -> None:
    """Raise ``AssertionError`` if the committed truecolor block drifted.

    The committed ``tui.tcss`` MUST carry exactly
    ``tcss_variable_block("truecolor")``.  This is the load-bearing
    "token refactor = same pixels" pin and the "no dangling/raw-hex
    drift" guard rolled into one.
    """
    expected = tcss_variable_block("truecolor")
    start = body.find(_TCSS_BEGIN)
    end = body.find(_TCSS_END)
    if start == -1 or end == -1:
        raise AssertionError(
            "tui.tcss is missing the DCENT-DAC-TOKENS sentinels"
        )
    end += len(_TCSS_END)
    got = body[start:end]
    if got != expected:
        raise AssertionError(
            "tui.tcss DAC token block has drifted from tui/palette.py::DAC.\n"
            "Regenerate it with palette.tcss_variable_block('truecolor')."
        )


# ---------------------------------------------------------------------------
# Banner reconcile — Rich ANSI-16 names -> the canonical DAC.
# ---------------------------------------------------------------------------

# The CLI banner speaks Rich's terminal-palette ANSI-16
# ("bright_green"/"yellow"/...) while the TUI speaks neon hex — same
# brand, but two distinct greens without this mapping.  Map every banner
# Rich name onto a DAC token; emit truecolor hex when the terminal
# supports it, the curated ANSI-16 name otherwise.
_BANNER_RICH_TO_TOKEN: dict[str, str] = {
    "bright_green": "dcent-green",
    "green": "dcent-green",
    "yellow": "dcent-amber",
    "bright_yellow": "dcent-yellow",
    "bright_cyan": "dcent-cyan",
    "cyan": "dcent-cyan",
    "magenta": "dcent-magenta",
    "bright_magenta": "dcent-magenta",
    "bright_white": "dcent-white",
    "white": "dcent-white",
    "dim": "dcent-dim",
}


def banner_style(rich_name: str, mode: str) -> str:
    """Translate a banner Rich colour token into a DAC-sourced style.

    ``rich_name`` may carry attributes ("bold bright_green",
    "dim bright_green") — attributes are preserved, only the colour
    word is remapped onto the canonical DAC for *mode*.

    * ``truecolor`` → the canonical hex (so the banner green is the
      *exact* ``#39ff14`` the TUI uses — closes the chromatic split).
    * ``ansi16`` → the curated Rich-16 name (continuous with the TUI's
      ansi16 token map).
    * ``mono`` → drop the colour entirely, keep only attributes (honours
      NO_COLOR consistently with the TUI resolver — no colour at all,
      emphasis via bold).
    """
    parts = rich_name.split()
    attrs = [p for p in parts if p in ("bold", "dim", "italic", "underline",
                                       "reverse", "blink", "strike")]
    color_words = [p for p in parts if p not in attrs]

    if mode == "mono":
        # NO_COLOR: emit no colour. Keep emphasis so [BOOT]/[ OK ] still
        # read as distinct weights. ``dim`` alone collapses to nothing
        # visible -> promote to a plain (default) style.
        kept = [a for a in attrs if a != "dim"]
        return " ".join(kept) if kept else "default"

    mapped: list[str] = []
    for w in color_words:
        tok = _BANNER_RICH_TO_TOKEN.get(w)
        if tok is None:
            mapped.append(w)  # unknown — pass through untouched
            continue
        if mode == "truecolor":
            mapped.append(TOKENS[tok].hex)
        else:  # ansi16
            mapped.append(TOKENS[tok].ansi16)

    style = " ".join(attrs + mapped).strip()
    return style or "default"


# ---------------------------------------------------------------------------
# Terminal colour-system bridge.
# ---------------------------------------------------------------------------

def color_system_for_mode(mode: str) -> str | None:
    """Map a palette mode to a Rich/Textual ``color_system`` value.

    ``truecolor`` → ``"truecolor"``; ``ansi16`` → ``"standard"``;
    ``mono`` → ``"none"`` (Rich emits zero colour escapes — the genuine
    observable NO_COLOR downgrade).
    """
    return {
        "truecolor": "truecolor",
        "ansi16": "standard",
        "mono": "none",
    }.get(mode)


def apply_color_system_env(
    env: dict[str, str] | None = None,
    *,
    color_system: str | None = None,
) -> str:
    """Resolve the mode and pin ``TEXTUAL_COLOR_SYSTEM`` to match it.

    Called early on the ``dcent tui`` path so the *observable* terminal
    output genuinely degrades under ``NO_COLOR`` (Textual stops emitting
    truecolor neon escapes) instead of letting Rich's down-sampler
    guess.  Returns the resolved mode.  Never raises.

    Idempotent and additive: a pre-existing explicit
    ``TEXTUAL_COLOR_SYSTEM`` is left alone unless ``NO_COLOR`` /
    ``DCENT_TUI_PALETTE`` demands a stricter floor.
    """
    target = os.environ if env is None else env
    try:
        mode = resolve_mode(target, color_system=color_system)
        cs = color_system_for_mode(mode)
        if cs is not None:
            # Only tighten, never loosen: if the operator already pinned
            # a no-colour system, keep it.
            existing = (target.get("TEXTUAL_COLOR_SYSTEM") or "").strip()
            if mode == "truecolor" and existing:
                return mode
            target["TEXTUAL_COLOR_SYSTEM"] = cs
        return mode
    except Exception:  # noqa: BLE001 — colour resolution must never crash the TUI
        return "truecolor"
