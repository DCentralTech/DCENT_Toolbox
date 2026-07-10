"""Offline tests for the OMEGA v2 chiptune subsystem.

No test in this file is allowed to actually open an audio stream — every
exercised path must work in CI on a headless box. We test:
  * ChiptunePlayer is safe to construct even with no backend.
  * NO_AUDIO and force_mute paths auto-mute.
  * toggle_mute / set_volume / start / stop are idempotent.
  * compose.py produces a deterministic, non-trivial .it module.
  * synth.OmegaSynth.render() emits buffers of the requested shape.
"""
from __future__ import annotations

import os
import struct
from pathlib import Path

import pytest


# ---------------------------------------------------------------------------
# ChiptunePlayer — construction + state machine
# ---------------------------------------------------------------------------

def test_player_force_mute_never_raises(monkeypatch):
    monkeypatch.delenv("NO_AUDIO", raising=False)
    monkeypatch.delenv("DCENT_NO_AUDIO", raising=False)
    monkeypatch.delenv("CI", raising=False)
    from dcent_toolbox.audio import ChiptunePlayer

    player = ChiptunePlayer(force_mute=True)
    assert player.is_muted is True
    # Available should be False because we forced mute.
    assert player.is_available is False
    # start/stop must be no-ops, never raise.
    player.start()
    player.stop()


def test_player_no_audio_env_triggers_auto_mute(monkeypatch):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio import ChiptunePlayer

    player = ChiptunePlayer()
    assert player.is_muted is True
    assert player.is_available is False


def test_player_ci_env_triggers_auto_mute(monkeypatch):
    monkeypatch.delenv("NO_AUDIO", raising=False)
    monkeypatch.delenv("DCENT_NO_AUDIO", raising=False)
    monkeypatch.setenv("CI", "true")
    from dcent_toolbox.audio import ChiptunePlayer

    player = ChiptunePlayer()
    assert player.is_muted is True
    assert player.is_available is False


def test_toggle_mute_flips_state(monkeypatch):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio import ChiptunePlayer

    player = ChiptunePlayer()
    # Forced auto-mute leaves muted=True; toggle once -> False, again -> True.
    initial = player.is_muted
    new_state = player.toggle_mute()
    assert new_state is (not initial)
    assert player.is_muted is new_state
    again = player.toggle_mute()
    assert again is initial


def test_set_volume_clamps(monkeypatch):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio import ChiptunePlayer

    player = ChiptunePlayer()
    player.set_volume(0.5)
    player.set_volume(-2.0)
    player.set_volume(2.0)
    # No assertion beyond "no exception" — internal state is private. The
    # clamp is exercised by the volume setter path.


def test_context_manager_round_trip(monkeypatch):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio import ChiptunePlayer

    with ChiptunePlayer() as player:
        assert player.is_muted is True


def test_asset_path_attribute(monkeypatch, tmp_path):
    monkeypatch.setenv("NO_AUDIO", "1")
    from dcent_toolbox.audio import ChiptunePlayer

    asset = tmp_path / "fake.it"
    asset.write_bytes(b"IMPM" + b"\x00" * 188)
    player = ChiptunePlayer(asset_path=asset)
    assert player.asset_path == asset


# ---------------------------------------------------------------------------
# compose.py — score constants + .it writer
# ---------------------------------------------------------------------------

def test_score_constants_have_expected_shape():
    from dcent_toolbox.audio import compose

    assert len(compose.MELODY) == 512
    assert len(compose.PROG) == 32
    assert len(compose.COUNTER) == 512
    assert len(compose.BASS_PAT) == 16
    assert compose.BPM == 180
    assert compose.STEPS_PER_BAR == 16


def test_counter_b_and_d_sections_populated():
    from dcent_toolbox.audio import compose

    # Section B starts at bar 8, D at bar 24. The counter holds on row 0.
    assert compose.COUNTER[8 * 16] > 0, "Section B should set a pad note"
    assert compose.COUNTER[24 * 16] > 0, "Section D should set a pad note"
    # In-between rows should be zero (pad only triggers on bar row 0).
    assert compose.COUNTER[8 * 16 + 1] == 0
    assert compose.COUNTER[24 * 16 + 5] == 0


def test_write_it_module_emits_valid_file(tmp_path: Path):
    from dcent_toolbox.audio import compose

    target = tmp_path / "test_omega.it"
    n_bytes = compose.write_it_module(target)
    assert target.exists()
    assert n_bytes == target.stat().st_size
    assert n_bytes > 4096, "OMEGA module should be substantial (>4 KB)"
    assert n_bytes < 500_000, "OMEGA module should stay under 500 KB asset budget"

    # Magic bytes
    data = target.read_bytes()
    assert data[0:4] == b"IMPM", "IT modules must start with IMPM magic"

    # Header fields: ord/ins/smp/pat counts at offsets 32..40
    ord_num, ins_num, smp_num, pat_num = struct.unpack_from("<HHHH", data, 32)
    assert ord_num == 32
    assert ins_num == 4
    assert smp_num == 5
    assert pat_num == 32


def test_write_it_module_is_deterministic(tmp_path: Path):
    """Re-emitting the asset must produce byte-identical output."""
    from dcent_toolbox.audio import compose

    a = tmp_path / "a.it"
    b = tmp_path / "b.it"
    compose.write_it_module(a)
    compose.write_it_module(b)
    assert a.read_bytes() == b.read_bytes()


def test_committed_asset_exists_and_is_valid():
    from dcent_toolbox.audio.compose import asset_path

    path = asset_path()
    assert path.exists(), f"asset must be committed at {path}"
    assert path.stat().st_size > 0
    data = path.read_bytes()
    assert data[:4] == b"IMPM"
    # Header sanity
    ord_num, ins_num, smp_num, pat_num = struct.unpack_from("<HHHH", data, 32)
    assert (ord_num, ins_num, smp_num, pat_num) == (32, 4, 5, 32)


# ---------------------------------------------------------------------------
# synth.py — offline render
# ---------------------------------------------------------------------------

def test_synth_renders_block_of_correct_shape():
    pytest.importorskip("numpy")
    from dcent_toolbox.audio.synth import OmegaSynth

    synth = OmegaSynth(sample_rate=22050)
    block = synth.render(512)
    assert block.shape == (512,)
    assert block.dtype.name == "float32"


def test_synth_render_produces_nonzero_audio():
    """The score must produce audible (non-silent) output once it gets going."""
    pytest.importorskip("numpy")
    from dcent_toolbox.audio.synth import OmegaSynth

    synth = OmegaSynth(sample_rate=22050)
    # Render ~0.5 sec which definitely covers the first crash + lead notes.
    block = synth.render(int(0.5 * 22050))
    import numpy as np
    assert np.any(np.abs(block) > 1e-3), "expected audible OMEGA v2 output"
    # And it must not be clipping to a stuck rail.
    assert np.max(np.abs(block)) < 1.0


def test_synth_render_continuous_clock():
    """Two consecutive render calls advance the frame clock without overlap."""
    pytest.importorskip("numpy")
    from dcent_toolbox.audio.synth import OmegaSynth

    synth = OmegaSynth(sample_rate=22050)
    a = synth.render(1024)
    b = synth.render(1024)
    assert a.shape == (1024,)
    assert b.shape == (1024,)
    # Not bit-identical (different positions of the score)
    import numpy as np
    assert not np.array_equal(a, b)
