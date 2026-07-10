"""Tests for the DCENTRAL release-group sigil widget (GroupTag).

Covers:
* the sigil text + frames keep the DCENTRAL name byte-identical,
* ``--no-fx`` (fx=False) → static, NO flicker timer (no churn / no leak),
* fx=True arms a flicker timer that is captured + stopped on unmount,
* GroupTag is a SEPARATE widget from the LOCKED ParticlesLogo (no
  shared code / no import of the breath pulse).
"""

from __future__ import annotations

import pytest

from dcent_toolbox.tui.widgets.group_tag import (
    GROUP_TAG_TEXT,
    GroupTag,
    _FRAMES,
    _FLICK_MIN_S,
    _FLICK_MAX_S,
)


def test_group_tag_text_is_the_group_sigil():
    assert "DCENTRAL R.G." in GROUP_TAG_TEXT
    assert "░▒▓" in GROUP_TAG_TEXT or "▓▒░" in GROUP_TAG_TEXT


def test_every_frame_keeps_group_name_byte_identical():
    # The flicker swaps only the surrounding shade-block ornament; the
    # bracketed group name must NEVER mutate (stays legible).
    for frame in _FRAMES:
        assert "[ DCENTRAL R.G. ]" in frame


def test_flicker_cadence_band_is_unstable_and_fast():
    # Scene-canon group tag: fast (80-120 ms) unstable flicker — NOT the
    # ParticlesLogo's locked 1.6 s gentle breath.
    assert 0.05 <= _FLICK_MIN_S < _FLICK_MAX_S <= 0.20


def test_no_fx_is_static_no_timer():
    w = GroupTag(fx=False)
    # Simulate mount without a Textual app.
    w.update = lambda *a, **k: None  # type: ignore[assignment]
    w.set_timer = lambda *a, **k: pytest.fail(  # type: ignore[assignment]
        "no-fx GroupTag must NOT arm a flicker timer"
    )
    w.on_mount()
    assert w.flicker_active is False
    assert w.current_frame_text() == _FRAMES[0]


def test_fx_arms_timer_and_unmount_stops_it():
    w = GroupTag(fx=True, seed=7)
    w.update = lambda *a, **k: None  # type: ignore[assignment]

    armed: list[object] = []
    stopped: list[object] = []

    class _FakeTimer:
        def stop(self) -> None:
            stopped.append(self)

    def _fake_set_timer(delay, cb):
        assert _FLICK_MIN_S <= delay <= _FLICK_MAX_S
        t = _FakeTimer()
        armed.append(t)
        return t

    w.set_timer = _fake_set_timer  # type: ignore[assignment]
    w.on_mount()
    assert w.flicker_active is True
    assert len(armed) == 1
    # Unmount must stop + drop the captured timer (decode_chars idiom).
    w.on_unmount()
    assert len(stopped) == 1
    assert w.flicker_active is False


def test_tick_advances_frame_and_rearms():
    w = GroupTag(fx=True, seed=1)
    painted: list[str] = []
    w.update = lambda s, *a, **k: painted.append(str(s))  # type: ignore

    timers: list[object] = []

    class _T:
        def stop(self) -> None:
            pass

    w.set_timer = lambda d, cb: timers.append(_T()) or timers[-1]  # type: ignore
    # is_mounted is read in _tick to decide whether to re-arm.
    type(w).is_mounted = property(lambda self: True)  # type: ignore
    try:
        w.on_mount()
        f0 = w._frame
        w._tick()
        assert w._frame == (f0 + 1) % len(_FRAMES)
        assert len(timers) >= 2  # re-armed after the tick
    finally:
        del type(w).is_mounted


def test_group_tag_is_separate_from_particles_logo():
    # GroupTag must not reuse the LOCKED ParticlesLogo breath pulse.
    # They are different widgets in different files; GroupTag must not
    # import the ParticlesLogo symbol or its breath-frame constant.
    import dcent_toolbox.tui.widgets.group_tag as gt

    assert not hasattr(gt, "ParticlesLogo"), (
        "GroupTag must not import ParticlesLogo"
    )
    src = __import__("inspect").getsource(gt)
    # The particles-logo breath-frame constant must not appear here.
    assert "_PULSE_FRAMES" not in src
    assert "_PULSE_TICK_S" not in src
    # No code line (non-comment, non-docstring) references the symbol.
    for line in src.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith('"'):
            continue
        assert "import" not in stripped or "particles_logo" not in stripped

    from dcent_toolbox.tui.widgets.particles_logo import ParticlesLogo

    assert GroupTag is not ParticlesLogo
    assert not issubclass(GroupTag, ParticlesLogo)
