"""Vibe Wave V1 C4-AUD — sting API + IT tempo + boot sting + --no-audio + epilog.

All offline. No test opens an audio stream; the module-level
``trigger_sting`` is a no-op when no player is running (the CI default),
which is exactly the safe path C1-DROP / fleet code depends on.
"""
from __future__ import annotations

import inspect
import os

import pytest


# ---------------------------------------------------------------------------
# 1. CROSS-MODULE CONTRACT — module-level trigger_sting
# ---------------------------------------------------------------------------

def test_trigger_sting_importable_at_exact_contract_path():
    # the drop handler codes to: from dcent_toolbox.audio.player import trigger_sting
    from dcent_toolbox.audio.player import trigger_sting

    assert callable(trigger_sting)


def test_trigger_sting_signature_is_name_str_returns_none():
    from dcent_toolbox.audio.player import trigger_sting

    sig = inspect.signature(trigger_sting)
    params = list(sig.parameters)
    assert params == ["name"], f"expected (name), got {params}"
    ann = sig.parameters["name"].annotation
    assert ann in (str, "str"), ann
    assert sig.return_annotation in (None, "None", type(None))


def test_trigger_sting_no_running_player_is_silent_no_op():
    from dcent_toolbox.audio.player import trigger_sting

    # No player constructed/started in this test → must be a clean no-op.
    for name in ("accepted_share", "boot_fanfare", "chain_dead", "disconnect"):
        assert trigger_sting(name) is None


def test_trigger_sting_unknown_name_never_raises():
    from dcent_toolbox.audio.player import trigger_sting

    for bogus in ("", "nope", "ACCEPTED_SHARE", None, 123):
        # Even non-str / None must not raise (contract: never raise).
        assert trigger_sting(bogus) is None  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "name",
    ["accepted_share", "boot_fanfare", "chain_dead", "disconnect"],
)
def test_trigger_sting_named_events_accepted(name):
    from dcent_toolbox.audio.player import trigger_sting

    assert trigger_sting(name) is None


def test_trigger_sting_no_op_when_no_audio_env(monkeypatch):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio.player import trigger_sting

    assert trigger_sting("accepted_share") is None


def test_trigger_sting_no_op_when_process_muted(monkeypatch):
    monkeypatch.delenv("NO_AUDIO", raising=False)
    monkeypatch.delenv("DCENT_NO_AUDIO", raising=False)
    from dcent_toolbox.audio.player import (
        is_process_muted,
        set_process_muted,
        trigger_sting,
    )

    try:
        set_process_muted(True)
        assert is_process_muted() is True
        assert trigger_sting("accepted_share") is None
    finally:
        set_process_muted(False)
        assert is_process_muted() is False


def test_player_instance_trigger_sting_is_no_op_when_muted(monkeypatch):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio import ChiptunePlayer

    p = ChiptunePlayer()
    assert p.is_muted is True
    # Instance method exists and is a safe no-op when muted.
    assert hasattr(p, "trigger_sting")
    assert p.trigger_sting("accepted_share") is None
    assert p.trigger_sting("bogus") is None


def test_trigger_sting_exported_from_player_all():
    from dcent_toolbox.audio import player

    assert "trigger_sting" in player.__all__


# ---------------------------------------------------------------------------
# Truthiness alignment — _env_disables_audio (shared by player + boot_splash)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "value,expect_disabled",
    [
        ("1", True),
        ("true", True),
        ("yes", True),
        ("anything", True),
        ("0", False),
        ("false", False),
        ("FALSE", False),
        ("", False),
    ],
)
def test_env_truthiness_rule_consistent(monkeypatch, value, expect_disabled):
    monkeypatch.delenv("DCENT_NO_AUDIO", raising=False)
    monkeypatch.setenv("NO_AUDIO", value)
    from dcent_toolbox.audio.player import _env_disables_audio

    assert _env_disables_audio() is expect_disabled


def test_boot_splash_audio_line_matches_player_truthiness(monkeypatch):
    # NO_AUDIO=0 must NOT mute (player.py rule). boot_splash must agree.
    monkeypatch.delenv("DCENT_NO_AUDIO", raising=False)
    monkeypatch.setenv("NO_AUDIO", "0")
    from dcent_toolbox.tui.screens import boot_splash

    rows = boot_splash._system_check_lines()
    audio_rows = [r for r in rows if "audio" in r[1]]
    assert audio_rows, rows
    # With NO_AUDIO=0 the label must NOT be the muted-by-env label.
    _ok, label = audio_rows[0]
    assert label != "audio muted (env)"

    # And NO_AUDIO=yes must mute it (matches player non-empty rule).
    monkeypatch.setenv("NO_AUDIO", "yes")
    rows2 = boot_splash._system_check_lines()
    audio_rows2 = [r for r in rows2 if "audio" in r[1]]
    assert audio_rows2[0] == (False, "audio muted (env)")


# ---------------------------------------------------------------------------
# 2. IT tracker tempo bug — must be 180, live synth unaffected
# ---------------------------------------------------------------------------

def test_it_header_tempo_is_180_not_120():
    from dcent_toolbox.audio import compose

    data = compose.build_omega_it()
    # Byte 50 = initial speed, byte 51 = initial tempo.
    assert data[50] == 6, "IS (speed) should stay 6"
    assert data[51] == 180, (
        f"IT tempo must be 180 for BPM=180 @ speed 6, got {data[51]}"
    )


def test_it_timing_formula_yields_720_rows_per_min():
    from dcent_toolbox.audio import compose

    data = compose.build_omega_it()
    speed = data[50]
    tempo = data[51]
    # rows/min = 24 * Tempo / Speed. 180 BPM @ 16 rows/bar = 720.
    assert 24 * tempo // speed == 720


def test_live_synth_step_seconds_still_correct_180bpm():
    from dcent_toolbox.audio import compose

    # The live synth path is driven by STEP_SECONDS, NOT the IT byte —
    # fixing the IT tempo must not desync the live mix.
    assert compose.BPM == 180
    assert compose.STEP_SECONDS == pytest.approx((60.0 / 180) / 4.0)


def test_committed_omega_it_uses_corrected_tempo():
    from dcent_toolbox.audio.compose import asset_path

    data = asset_path().read_bytes()
    assert data[:4] == b"IMPM"
    assert data[51] == 180, "committed omega.it must carry the fixed tempo"


def test_it_module_still_deterministic(tmp_path):
    from dcent_toolbox.audio import compose

    a = tmp_path / "a.it"
    b = tmp_path / "b.it"
    compose.write_it_module(a)
    compose.write_it_module(b)
    assert a.read_bytes() == b.read_bytes()


# ---------------------------------------------------------------------------
# Sting voice layer (synth.build_sting)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name",
    ["accepted_share", "boot_fanfare", "chain_dead", "disconnect"],
)
def test_build_sting_renders_bounded_one_shot(name):
    from dcent_toolbox.audio import synth

    buf = synth.build_sting(name, sr=44100)
    assert buf.dtype.name == "float32"
    n = buf.shape[0]
    assert n > 0, f"{name} sting should produce audio"
    # All stings are short one-shots (well under a second).
    assert n < 44100, f"{name} sting too long ({n} frames)"


def test_build_sting_unknown_is_empty_no_raise():
    from dcent_toolbox.audio import synth

    buf = synth.build_sting("totally-not-a-sting")
    assert buf.shape[0] == 0


def test_omega_synth_trigger_sting_does_not_corrupt_loop():
    """Injecting a sting must keep render() producing the requested shape
    and never throw — the looping score continues underneath it."""
    from dcent_toolbox.audio import synth

    s = synth.OmegaSynth(sample_rate=44100)
    before = s.render(1024)
    assert before.shape == (1024,)
    s.trigger_sting("accepted_share")
    after = s.render(1024)
    assert after.shape == (1024,), "render shape must be stable after a sting"
    # And the score keeps going for many more blocks without error.
    for _ in range(8):
        assert s.render(1024).shape == (1024,)


def test_omega_synth_trigger_sting_unknown_is_safe_no_op():
    from dcent_toolbox.audio import synth

    s = synth.OmegaSynth(sample_rate=44100)
    s.trigger_sting("bogus")  # must not raise / not enqueue
    assert s.render(512).shape == (512,)


# ---------------------------------------------------------------------------
# 3. Boot splash fires the boot fanfare sting on decode-complete
# ---------------------------------------------------------------------------

def test_boot_splash_fires_boot_fanfare_on_decode_complete(monkeypatch):
    calls = []

    import dcent_toolbox.audio.player as player_mod

    monkeypatch.setattr(player_mod, "trigger_sting", lambda n: calls.append(n))

    from dcent_toolbox.tui.screens.boot_splash import BootSplashScreen

    splash = BootSplashScreen("DCENT", auto_dismiss_ms=0)
    assert splash._boot_sting_fired is False

    splash.on_decode_complete(object())  # event arg unused
    assert calls == ["boot_fanfare"], calls
    assert splash._boot_sting_fired is True

    # Idempotent — a second DecodeComplete must NOT re-fire.
    splash.on_decode_complete(object())
    assert calls == ["boot_fanfare"], "boot sting must fire exactly once"


def test_boot_splash_decode_complete_never_raises_if_audio_broken(monkeypatch):
    import dcent_toolbox.audio.player as player_mod

    def _boom(_n):
        raise RuntimeError("audio backend exploded")

    monkeypatch.setattr(player_mod, "trigger_sting", _boom)
    from dcent_toolbox.tui.screens.boot_splash import BootSplashScreen

    splash = BootSplashScreen("DCENT", auto_dismiss_ms=0)
    # Must not propagate — the splash never crashes on audio.
    splash.on_decode_complete(object())
    assert splash._boot_sting_fired is True


# ---------------------------------------------------------------------------
# 4. dcent tui --no-audio / --mute flag
# ---------------------------------------------------------------------------

def _build_tui_parser():
    import argparse

    from dcent_toolbox.cli.commands import tui as tui_cmd

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    tui_cmd.register(sub)
    return parser


def test_tui_has_no_audio_flag():
    parser = _build_tui_parser()
    ns = parser.parse_args(["tui", "--no-audio"])
    assert getattr(ns, "no_audio") is True


def test_tui_mute_is_alias_for_no_audio():
    parser = _build_tui_parser()
    ns = parser.parse_args(["tui", "--mute"])
    assert getattr(ns, "no_audio") is True


def test_tui_no_audio_default_false():
    parser = _build_tui_parser()
    ns = parser.parse_args(["tui"])
    assert getattr(ns, "no_audio") is False


def test_tui_no_audio_is_orthogonal_to_no_fx():
    parser = _build_tui_parser()
    ns = parser.parse_args(["tui", "--no-fx"])
    # --no-fx alone must NOT mute audio.
    assert getattr(ns, "no_audio") is False
    assert getattr(ns, "no_fx") is True


def test_tui_run_no_audio_latches_process_mute(monkeypatch):
    """`dcent tui --no-audio` must set the process mute latch before the
    app constructs its player."""
    import dcent_toolbox.audio.player as player_mod
    from dcent_toolbox.cli.commands import tui as tui_cmd

    seen = {}

    def _fake_run_app(**kwargs):
        seen["muted_at_launch"] = player_mod.is_process_muted()

    # Patch the lazily-imported run() in tui.app.
    import dcent_toolbox.tui.app as tui_app

    monkeypatch.setattr(tui_app, "run", _fake_run_app)
    monkeypatch.setattr(player_mod, "_PROCESS_MUTED", False, raising=False)

    parser = _build_tui_parser()
    ns = parser.parse_args(["tui", "--no-audio", "--mock"])
    try:
        tui_cmd.run(ns)
        assert seen.get("muted_at_launch") is True
    finally:
        player_mod.set_process_muted(False)


# ---------------------------------------------------------------------------
# 5. cli/app.py epilog leads with `dcent doctor`
# ---------------------------------------------------------------------------

def test_cli_epilog_leads_quick_examples_with_dcent_doctor(capsys):
    import dcent_toolbox.cli.app as cli_app

    with pytest.raises(SystemExit):
        cli_app.main(["--help"])
    out = capsys.readouterr().out

    assert "Quick examples:" in out
    after = out.split("Quick examples:", 1)[1]
    lines = [ln.strip() for ln in after.splitlines() if ln.strip()]
    assert lines, "Quick examples block should not be empty"
    # The FIRST quick example must be `dcent doctor`.
    assert lines[0].startswith("dcent doctor"), lines[0]
    # And the canonical-first-step one-liner must be present.
    assert "canonical first step" in out
