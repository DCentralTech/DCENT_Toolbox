"""DAC token-system + NO_COLOR resolver + banner-reconcile tests.

Vibe Wave V1-C3 (H10 / audit-11 + folds V1-D a11y HIGH-1).

Contracts pinned here:

* ``tui.tcss`` is a real token system — every ``$dcent-*`` reference is
  defined (no dangling token), zero raw hex/rgba literals outside the
  generated DAC block, and the committed truecolor block is byte-equal
  to what ``palette.py`` generates (token refactor == same pixels).
* The default truecolor path is pixel-identical to the pre-token
  stylesheet (loaded in a real Textual app, computed styles compared).
* ``NO_COLOR=1`` resolves to a *curated* fallback (not neon truecolor,
  not an unreadable monochrome soup) and constructing the TUI with that
  stylesheet does not crash.
* ``--no-fx`` and ``NO_COLOR`` compose (orthogonal switches).
* The banner green is the *exact same* canonical DAC green the TUI uses
  (closes the "two greens 0.3 s apart" split) under both modes.
* BounceScroller (h3/amp1/wl0.08) + ParticlesLogo brand isolation are
  untouched by the tokenisation.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from dcent_toolbox.tui import palette as P

_TCSS = (
    Path(__file__).resolve().parents[1]
    / "src" / "dcent_toolbox" / "tui" / "tui.tcss"
)


@pytest.fixture(scope="module")
def tcss_body() -> str:
    return _TCSS.read_text(encoding="utf-8")


def _strip_comments(css: str) -> str:
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


# ---------------------------------------------------------------------------
# H10 — real token system, no drift, no dangling tokens.
# ---------------------------------------------------------------------------

def test_committed_tcss_block_in_sync_with_palette(tcss_body: str) -> None:
    """The committed truecolor token block == palette.py's generator.

    This is the load-bearing "token refactor, not re-theme" pin: if a
    colour value drifts in either place this fails.
    """
    P.assert_tcss_in_sync(tcss_body)


def test_no_raw_hex_or_rgba_outside_generated_block(tcss_body: str) -> None:
    """Zero raw colour literals outside the DCENT-DAC-TOKENS block.

    The whole point of H10: ~150 hand-copied hex literals (already
    drifting per audit-11) collapse into one generated source.
    """
    s = tcss_body.find(P._TCSS_BEGIN)
    e = tcss_body.find(P._TCSS_END) + len(P._TCSS_END)
    outside = tcss_body[:s] + tcss_body[e:]
    assert not re.findall(r"#[0-9A-Fa-f]{3,8}\b", outside)
    assert not re.findall(r"rgba?\(", outside)


def test_every_referenced_token_is_defined(tcss_body: str) -> None:
    """No dangling ``$dcent-*`` reference (comments excluded)."""
    body = _strip_comments(tcss_body)
    defined = set(re.findall(r"^\$([a-z0-9-]+)\s*:", body, re.M))
    refs = set(re.findall(r"\$([a-z0-9-]+)", body))
    dangling = sorted(t for t in refs if t not in defined)
    assert dangling == [], f"dangling tokens: {dangling}"


def test_no_defined_token_is_unused(tcss_body: str) -> None:
    """No dead DAC entry — every defined token is actually referenced."""
    body = _strip_comments(tcss_body)
    defined = set(re.findall(r"^\$([a-z0-9-]+)\s*:", body, re.M))
    refs = set(re.findall(r"\$([a-z0-9-]+)", body))
    unused = sorted(d for d in defined if d not in refs)
    assert unused == [], f"defined-but-unreferenced tokens: {unused}"


def test_dac_is_at_most_16_entries() -> None:
    """The DAC is a real scene DAC — 13 functional + brand + bond ≤ 16."""
    assert len(P.DAC) == 16
    locked = [e for e in P.DAC if e.locked]
    assert len(locked) == 2  # brand-orange + bond ONLY


def test_brand_tokens_locked_and_isolated(tcss_body: str) -> None:
    """ParticlesLogo brand isolation preserved (audit-11 'best decision').

    ``$dcent-brand-orange`` / ``$dcent-bond`` are DEFINED (DAC
    completeness) but the scene chrome must NEVER reference them — the
    brand mark lives only in particles_logo.py.
    """
    # Slice the rules region from the ORIGINAL body (sentinels intact),
    # then strip comments so only real selector bodies remain.
    rules = _strip_comments(
        tcss_body[tcss_body.find(P._TCSS_END) + len(P._TCSS_END):]
    )
    assert "$dcent-brand-orange" not in rules
    assert "$dcent-bond" not in rules
    for tok in ("dcent-brand-orange", "dcent-bond"):
        assert P.TOKENS[tok].locked is True


# ---------------------------------------------------------------------------
# Default truecolor path is pixel-identical to the pre-token stylesheet.
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def old_tcss() -> str:
    """The pre-tokenisation tui.tcss (the vibe-wave-w0 baseline)."""
    out = subprocess.run(
        ["git", "show",
         "vibe-wave-w0:projects/dcent-toolbox/src/dcent_toolbox/tui/tui.tcss"],
        capture_output=True, text=True, encoding="utf-8",
        cwd=str(Path(__file__).resolve().parents[3]),
    )
    if out.returncode != 0 or not out.stdout:
        pytest.skip("vibe-wave-w0 ref unavailable in this checkout")
    return out.stdout


@pytest.mark.asyncio
async def test_default_truecolor_path_is_pixel_identical(
    tcss_body: str, old_tcss: str
) -> None:
    """Computed styles match the OLD stylesheet exactly across the UI.

    Loads both stylesheets in a real Textual app and diffs the computed
    color/background/border on a broad selector set. Hard constraint:
    NO rendered-colour change for the default path.
    """
    from textual.app import App
    from textual.widgets import Static

    probe_classes = [
        "title-bar", "box", "box-title", "rainbow-border", "output-panel",
        "output-panel-header", "output-panel-footer", "row-selected",
        "palette-title", "palette-list", "device-menu-title",
        "arg-prompt-title", "arg-prompt-field-label", "arg-prompt-error",
        "install-wizard-title", "install-wizard-stepper",
        "install-wizard-body", "install-wizard-hint",
        "install-wizard-body-wrap", "confirm-targets", "confirm-warning",
        "confirm-body", "confirm-prompt", "help-modal-title",
        "help-modal-footer", "risk-badge-read", "risk-badge-write",
        "risk-badge-destructive", "risk-badge-lab", "detail-header",
        "detail-footer", "detail-tab-status", "detail-tab-footer",
        "overview-body", "logs-body", "fleet-ops-title", "fleet-ops-scope",
        "fleet-plan-summary", "fleet-plan-prompt", "device-menu-footer",
        "log-block", "fkey-bar",
    ]
    probe_ids = [
        "bounce-scroller", "logo", "wave-text", "devices-container",
        "log-container",
    ]

    def make(css: str):
        class _T(App):
            CSS = css

            def compose(self):
                for c in probe_classes:
                    yield Static(c, classes=c)
                for i in probe_ids:
                    yield Static(i, id=i)
        return _T()

    async def styles_of(css: str) -> dict[str, str]:
        app = make(css)
        out: dict[str, str] = {}
        async with app.run_test():
            out["Screen:color"] = str(app.screen.styles.color)
            out["Screen:background"] = str(app.screen.styles.background)
            for c in probe_classes:
                w = app.query(f".{c}").first()
                out[f"{c}:color"] = str(w.styles.color)
                out[f"{c}:background"] = str(w.styles.background)
                out[f"{c}:border"] = str(w.styles.border)
            for i in probe_ids:
                w = app.query_one(f"#{i}", Static)
                out[f"{i}:color"] = str(w.styles.color)
                out[f"{i}:background"] = str(w.styles.background)
        return out

    old = await styles_of(old_tcss)
    new = await styles_of(tcss_body)
    diffs = {k: (old.get(k), new.get(k)) for k in set(old) | set(new)
             if old.get(k) != new.get(k)}
    assert diffs == {}, f"pixel diffs: {diffs}"
    assert len(new) > 100  # the probe set really exercised the stylesheet


def test_bounce_scroller_geometry_untouched(tcss_body: str) -> None:
    """BounceScroller h3/amp1/wl0.08 contract: tcss height stays 3.

    Only the colour is tokenised; the LOCKED gentle-vibe geometry
    (#bounce-scroller height: 3) must not move.
    """
    block = tcss_body[tcss_body.find("#bounce-scroller {"):]
    block = block[: block.find("}")]
    assert "height: 3;" in block
    assert "color: $dcent-cyan;" in block  # tokenised, same value


# ---------------------------------------------------------------------------
# NO_COLOR resolver — curated fallback, never neon, never soup, no crash.
# ---------------------------------------------------------------------------

def test_resolve_mode_no_color_is_mono() -> None:
    assert P.resolve_mode({"NO_COLOR": "1"}) == "mono"
    assert P.resolve_mode({"NO_COLOR": "anything"}) == "mono"


def test_resolve_mode_default_is_truecolor() -> None:
    assert P.resolve_mode({}) == "truecolor"


def test_resolve_mode_explicit_override() -> None:
    assert P.resolve_mode({"DCENT_TUI_PALETTE": "ansi16"}) == "ansi16"
    assert P.resolve_mode({"DCENT_TUI_PALETTE": "mono"}) == "mono"
    assert P.resolve_mode({"DCENT_TUI_PALETTE": "truecolor"}) == "truecolor"


def test_no_color_floors_explicit_truecolor_override() -> None:
    """NO_COLOR is a floor: pinned truecolor still can't emit neon."""
    mode = P.resolve_mode({"NO_COLOR": "1", "DCENT_TUI_PALETTE": "truecolor"})
    assert mode == "ansi16"


def test_resolve_mode_from_color_system() -> None:
    assert P.resolve_mode({}, color_system="truecolor") == "truecolor"
    assert P.resolve_mode({}, color_system="standard") == "ansi16"
    assert P.resolve_mode({}, color_system="256") == "ansi16"
    assert P.resolve_mode({}, color_system="none") == "mono"


def test_no_color_token_map_is_not_truecolor_neon() -> None:
    """The curated fallback must NOT be the neon hexes."""
    tc = P.token_map("truecolor")
    mono = P.token_map("mono")
    a16 = P.token_map("ansi16")
    # neon green/cyan/magenta gone in both fallbacks
    for tok in ("dcent-green", "dcent-cyan", "dcent-magenta"):
        assert mono[tok] != tc[tok]
        assert a16[tok] != tc[tok]
        assert not mono[tok].startswith("#39ff14")
    # mono is legible greyscale-on-black, not an unreadable soup:
    # the bg is true black and the primary text is near-white.
    assert mono["dcent-bg"] == "#000000"
    assert mono["dcent-white"] == "#ffffff"
    assert mono["dcent-green"] == "#f0f0f0"  # OK/read reads as bright
    # ansi16 keeps semantics (green=ok, red=danger, magenta=accent)
    assert a16["dcent-green"] == "ansi_bright_green"
    assert a16["dcent-red"] == "ansi_bright_red"
    assert a16["dcent-magenta"] == "ansi_bright_magenta"


@pytest.mark.parametrize("mode", ["truecolor", "ansi16", "mono"])
@pytest.mark.asyncio
async def test_resolved_stylesheet_loads_without_crash(
    tcss_body: str, mode: str
) -> None:
    """build_tcss(body, mode) parses + applies in a real Textual app."""
    from textual.app import App
    from textual.widgets import Static

    css = P.build_tcss(tcss_body, mode)

    class _T(App):
        CSS = css

        def compose(self):
            yield Static("x", classes="title-bar")
            yield Static("y", id="bounce-scroller")

    app = _T()
    async with app.run_test():
        # No StylesheetParseError raised => the curated fallback is valid.
        assert app.query(".title-bar").first().styles.color is not None


@pytest.mark.asyncio
async def test_real_tui_app_does_not_crash_under_no_color(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The actual DcentToolboxTUI boots under NO_COLOR with the curated
    fallback stylesheet — proves the resolver composes with the real app
    (not just an isolated probe) and never crashes.

    ``--no-fx`` and ``NO_COLOR`` are orthogonal and compose: the app is
    constructed with enable_fx=False AND the mono stylesheet.
    """
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("DCENT_FAST_BOOT", "1")  # skip splash

    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.data import MockDataSource

    mode = P.resolve_mode()
    assert mode == "mono"
    css = P.build_tcss(_TCSS.read_text(encoding="utf-8"), mode)

    app = DcentToolboxTUI(
        data_source=MockDataSource(seed=1),
        enable_audio=False,
        enable_fx=False,  # NO_COLOR composes with --no-fx
        show_splash=False,
    )
    # Apply the resolved curated stylesheet the way app.py's wiring
    # seam will (documented in palette.py). Then boot the real app.
    app.CSS = css
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.is_running


def test_apply_color_system_env_tightens_under_no_color() -> None:
    env: dict[str, str] = {"NO_COLOR": "1"}
    mode = P.apply_color_system_env(env)
    assert mode == "mono"
    assert env["TEXTUAL_COLOR_SYSTEM"] == "none"


def test_apply_color_system_env_never_raises() -> None:
    # Garbage in -> truecolor default, no exception.
    assert P.apply_color_system_env({"DCENT_TUI_PALETTE": "garbage"}) in (
        "truecolor", "ansi16", "mono"
    )


# ---------------------------------------------------------------------------
# Banner reconcile — same green as the TUI, NO_COLOR-consistent.
# ---------------------------------------------------------------------------

def test_banner_truecolor_green_is_canonical_dac_green() -> None:
    """The banner's truecolor green == the TUI's $dcent-green exactly."""
    from dcent_toolbox.cli import banner as B

    style = P.banner_style("bold bright_green", "truecolor")
    assert P.TOKENS["dcent-green"].hex in style  # #39ff14
    # And the TUI's tcss token is the same value (one source of truth).
    assert P.token_map("truecolor")["dcent-green"] == P.TOKENS["dcent-green"].hex
    assert B._style("bold bright_green", "truecolor") == "bold #39ff14"


def test_banner_ansi16_is_continuous_with_tui_ansi16() -> None:
    """Banner ansi16 green == the Rich spelling of the TUI ansi16 green."""
    rich_name = P.token_map("ansi16", dialect="rich")["dcent-green"]
    assert P.banner_style("bright_green", "ansi16") == rich_name
    # tcss spelling is the ansi_ prefixed form of the same choice
    assert P.token_map("ansi16")["dcent-green"] == "ansi_" + rich_name


def test_banner_mono_drops_colour_keeps_emphasis() -> None:
    """NO_COLOR: banner emits no colour but keeps bold so [ OK ]/[BOOT]
    still read as distinct weights (honoured like the TUI resolver)."""
    assert P.banner_style("bold bright_green", "mono") == "bold"
    assert P.banner_style("bright_green", "mono") == "default"
    assert P.banner_style("dim bright_green", "mono") == "default"


def test_banner_format_boot_line_uses_dac(monkeypatch: pytest.MonkeyPatch) -> None:
    """_format_boot_line renders DAC-sourced styles in every mode."""
    from dcent_toolbox.cli import banner as B

    tc = B._format_boot_line("OK", "ready", "truecolor")
    assert "ready" in tc.plain
    # The OK label span carries the canonical green in truecolor.
    spans = [s for s in tc.spans]
    assert any("#39ff14" in str(s.style) for s in spans)
    mono = B._format_boot_line("OK", "ready", "mono")
    assert all("#39ff14" not in str(s.style) for s in mono.spans)


def test_banner_still_suppressed_entirely_under_no_color() -> None:
    """should_show_vibes already returns False on NO_COLOR — the CLI
    banner is fully suppressed (the strongest NO_COLOR honour). The
    mode plumbing is for non-NO_COLOR ansi16/256 terminals + parity."""
    from dcent_toolbox.cli import banner as B
    import argparse

    args = argparse.Namespace(command="info", output_format="table",
                              quiet=False)

    class _FakeTTY:
        def isatty(self) -> bool:
            return True

    assert B.should_show_vibes(args, {"NO_COLOR": "1"},
                               stdout=_FakeTTY()) is False
