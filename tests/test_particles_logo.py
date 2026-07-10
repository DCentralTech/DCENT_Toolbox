"""Tests for the D-Central particles logo widget (supremacy/s1-01).

Pins the gentle-pulse contract: pulse is 4 frames, swaps only ``▓``/``█``/``▒``
body chars inside ``[orange1]…[/]`` runs, leaves bonds (``━`` / ``▰`` / ``┃``),
highlights (``░``), and the ``D-CENTRAL`` wordmark byte-identical across
frames.
"""

from __future__ import annotations

import re

import pytest
from rich.console import Console

from dcent_toolbox.tui.widgets.particles_logo import (
    PARTICLES_LOGO_LARGE,
    PARTICLES_LOGO_MEDIUM,
    PARTICLES_LOGO_MINI,
    ParticlesLogo,
    _apply_pulse,
    _strip_markup,
)


_SIZE_VARIANTS = [
    ("mini", PARTICLES_LOGO_MINI),
    ("medium", PARTICLES_LOGO_MEDIUM),
    ("large", PARTICLES_LOGO_LARGE),
]


def _max_plain_width(markup: str) -> int:
    """Strip Rich tags and return the widest plain-text row."""
    plain = _strip_markup(markup)
    return max((len(row) for row in plain.split("\n")), default=0)


# ---------------------------------------------------------------------------
# Test 1 — Rich.Console renders MINI/MEDIUM/LARGE without ValueError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("size,markup", _SIZE_VARIANTS)
def test_markup_parses_for_each_size(size: str, markup: str) -> None:
    """Each variant's markup must parse + render cleanly through Rich.

    We capture into a recorded console (no real TTY) so the test is
    safe in CI / pipes; the assertion is just "no exception, produced
    output".
    """
    console = Console(width=200, record=True, force_terminal=False)
    # Rich raises ValueError / MarkupError on unbalanced tags.
    console.print(markup)
    out = console.export_text()
    assert out  # produced some output
    # Every variant must include the D-CENTRAL wordmark, in either of
    # its two spellings (mini uses "D-CENTRAL", medium/large use the
    # spaced "D ─ C E N T R A L").
    assert ("D-CENTRAL" in out) or ("D ─ C E N T R A L" in out), (
        f"{size}: wordmark missing from rendered output"
    )


# ---------------------------------------------------------------------------
# Test 2 — fx=False strips Rich markup tags
# ---------------------------------------------------------------------------


def test_fx_false_strips_color_markup() -> None:
    """ParticlesLogo(size=mini, fx=False) content must contain no markup tags."""
    # Use render_to_text() rather than mounting the widget — Textual's
    # App.run_test() isn't required for this assertion and would add
    # heavyweight async harness for what is a pure markup check.
    widget = ParticlesLogo(size="mini", fx=False)
    text = widget.render_to_text()
    rendered = text.plain
    # No Rich markup tags should survive.
    assert "[orange1]" not in rendered
    assert "[/orange1]" not in rendered
    assert "[/]" not in rendered
    assert "[white]" not in rendered
    assert "[grey15]" not in rendered
    assert "[dim white]" not in rendered
    # Also assert the brand orange hex is absent (defensive — the
    # widget's fx-false path never embeds raw hex, but the audit calls
    # this out explicitly).
    assert "#f08020" not in rendered.lower()
    # But the glyphs must still be present.
    assert "█" in rendered
    assert "D" in rendered and "C" in rendered


# ---------------------------------------------------------------------------
# Test 3 — sizes render at expected widths
# ---------------------------------------------------------------------------


def test_sizes_render_at_expected_widths() -> None:
    """Each variant must fit within the design canvas.

    Audit calls out MINI 16×8, MEDIUM 40×18, LARGE 80×36; we assert a
    slightly looser MINI≤22 / MEDIUM≤44 / LARGE≤84 ceiling so future
    sphere tweaks have headroom without breaking the contract.

    Width is measured via plain-text strip (the most reliable measure
    of glyph columns; Rich's ``render_lines`` pads to the console
    width, which would mask geometry regressions). We additionally
    sanity-check that ``Console.render_lines`` doesn't blow up at the
    declared width target — the markup must produce that many rows of
    valid Segments.
    """
    assert _max_plain_width(PARTICLES_LOGO_MINI) <= 22
    assert _max_plain_width(PARTICLES_LOGO_MEDIUM) <= 44
    assert _max_plain_width(PARTICLES_LOGO_LARGE) <= 84

    # Defensive — render_lines at the design-canvas width must produce
    # the right number of physical rows (sanity, not exact-equal because
    # trailing newlines split differently across variants).
    console = Console(width=200, force_terminal=False)
    from rich.markup import render as rich_render

    for markup, min_rows in (
        (PARTICLES_LOGO_MINI, 7),
        (PARTICLES_LOGO_MEDIUM, 18),
        (PARTICLES_LOGO_LARGE, 30),
    ):
        text = rich_render(markup)
        lines = console.render_lines(text, console.options.update(width=200))
        assert len(lines) >= min_rows


# ---------------------------------------------------------------------------
# Test 4 — pulse animation only mutates orange sphere body chars
# ---------------------------------------------------------------------------


_BOND_HIGHLIGHT_CHARS = ("━", "▰", "┃", "░")
_TAG_RE = re.compile(r"\[/?[^\]]*\]")


def _strip_orange_runs(markup: str) -> str:
    """Return *markup* with everything inside ``[orange1]…[/]`` runs removed.

    Keeps the surrounding spaces, all bond runs (grey15), all
    highlight runs (white / bold white / dim white), the wordmark
    text, and the literal tag markers themselves. Used to assert the
    pulse never touches non-sphere content.
    """
    out: list[str] = []
    in_orange = False
    i = 0
    n = len(markup)
    open_tag = "[orange1]"
    close_tag = "[/]"
    while i < n:
        if not in_orange and markup.startswith(open_tag, i):
            in_orange = True
            out.append(open_tag)
            i += len(open_tag)
            continue
        if in_orange and markup.startswith(close_tag, i):
            in_orange = False
            out.append(close_tag)
            i += len(close_tag)
            continue
        if not in_orange:
            out.append(markup[i])
        # Inside orange: skip (consume but don't append).
        i += 1
    return "".join(out)


def test_animation_pulse_only_mutates_body_chars() -> None:
    """Walk the 4-frame pulse cycle; assert invariants on every frame.

    Pinned contract:

    * Frames 0 and 2 (rest) must be byte-identical to the source markup.
    * Frames 1 and 3 (swell up / down) may only differ in characters
      inside ``[orange1]…[/]`` runs. Specifically, the only allowed
      mutation is ``▓`` → ``█`` (frame 1) and ``▓`` → ``▒`` (frame 3).
    * Bonds (``━`` / ``▰`` / ``┃``), highlights (``░``), and the
      ``D-CENTRAL`` / ``D ─ C E N T R A L`` wordmark must be byte-identical
      across all 4 frames.
    """
    source = PARTICLES_LOGO_MEDIUM
    frames = [_apply_pulse(source, f) for f in range(4)]

    # Rest frames byte-identical to source.
    assert frames[0] == source
    assert frames[2] == source

    # Non-orange content (bonds + highlights + wordmark + tags + spacing)
    # MUST be byte-identical across every frame.
    source_non_orange = _strip_orange_runs(source)
    for f, frame_markup in enumerate(frames):
        frame_non_orange = _strip_orange_runs(frame_markup)
        assert frame_non_orange == source_non_orange, (
            f"frame {f}: pulse mutated content outside [orange1] runs"
        )

    # Every individual bond / highlight glyph must appear the same
    # number of times across the source AND every frame — this catches
    # any accidental swap that lives inside an orange run but happens
    # to consume a glyph type we promised never to touch.
    for ch in _BOND_HIGHLIGHT_CHARS:
        source_count = source.count(ch)
        for f, frame_markup in enumerate(frames):
            assert frame_markup.count(ch) == source_count, (
                f"frame {f}: bond/highlight glyph {ch!r} count changed"
                f" ({frame_markup.count(ch)} vs {source_count})"
            )

    # Wordmark text must survive identically — check the medium/large
    # spaced form. The string is plain text inside a [bold white]…[/]
    # run so the pulse code (which only ticks orange) must not touch it.
    wordmark = "D ─ C E N T R A L"
    assert wordmark in source
    for f, frame_markup in enumerate(frames):
        assert frame_markup.count(wordmark) == source.count(wordmark), (
            f"frame {f}: wordmark count changed"
        )

    # Swell-up (frame 1): expect at least one ▓ → █ mutation somewhere
    # inside an orange run (i.e. total ▓ count drops, total █ count rises).
    assert frames[1].count("▓") < source.count("▓"), (
        "frame 1: pulse must reduce ▓ count (swell up)"
    )
    # Swell-down (frame 3): expect at least one ▓ → ▒ mutation
    # (▓ count drops, ▒ count rises).
    assert frames[3].count("▓") < source.count("▓"), (
        "frame 3: pulse must reduce ▓ count (swell down)"
    )
    assert frames[3].count("▒") > source.count("▒"), (
        "frame 3: pulse must raise ▒ count (swell down)"
    )

    # And critically — frame 1 must NOT introduce any new ▒ chars (would
    # be a swell-down behaviour leaking into the swell-up frame).
    assert frames[1].count("▒") == source.count("▒"), (
        "frame 1: swell-up must not touch ▒"
    )


# ---------------------------------------------------------------------------
# Test 5 — pulse timer is captured and cleaned up on unmount (no leak)
# ---------------------------------------------------------------------------


def _run(coro) -> None:
    import asyncio

    asyncio.run(coro)


def test_pulse_timer_stops_on_unmount() -> None:
    """Animated ParticlesLogo must stop its pulse interval on unmount.

    The L-keybind detaches/re-attaches this widget; an uncaptured timer
    could leak on a stale reference (audit-03 MEDIUM-1). The 1.6 s
    body-chars-only breath contract is unaffected — only the timer
    lifecycle is asserted here.
    """
    textual = pytest.importorskip("textual")
    from textual.app import App, ComposeResult

    class _LogoApp(App):
        def compose(self) -> ComposeResult:
            yield ParticlesLogo(size="mini", fx=True, animated=True)

    async def _body() -> None:
        app = _LogoApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.05)
            w = app.query_one(ParticlesLogo)
            assert w._timer is not None, "animated logo should own a pulse timer"
        # Unmounted by the context exit — handle must be cleared.
        assert w._timer is None, "ParticlesLogo leaked its pulse timer"

    _run(_body())


def test_non_animated_logo_never_starts_a_timer() -> None:
    textual = pytest.importorskip("textual")
    from textual.app import App, ComposeResult

    class _LogoApp(App):
        def compose(self) -> ComposeResult:
            yield ParticlesLogo(size="mini", fx=True, animated=False)

    async def _body() -> None:
        app = _LogoApp()
        async with app.run_test() as pilot:
            await pilot.pause(0.05)
            w = app.query_one(ParticlesLogo)
            assert w._timer is None

    _run(_body())
