"""Synthetic independent-observer ordering controls. These events are not guest traces."""
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dcentos/emu-twin/track-b/b2"))
from native_cut_trace import verify_cut


@pytest.mark.parametrize("cause", ["panic", "external-death", "unarmed"])
@pytest.mark.parametrize("fault", [False, True])
def test_cut_receipt_pair(cause, fault):
    identity = ("am2-s19", "native", "a" * 64, "synthetic-boot")
    if cause == "unarmed":
        rows = [("admission-refused", {}), ("gpio907-output", {"raw": 0 if fault else 1})]
    else:
        rows = [("armed", {}), ("gpio907-output", {"raw": 1}), ("gpio907-write", {"raw": 0}),
                ("gpio907-output", {"raw": 0})]
        if cause == "panic":
            rows += [("panic", {}), ("work-fenced", {}), ("gpio907-write", {"raw": 1}),
                     ("gpio907-output", {"raw": 1}), ("diagnostics", {}),
                     ("sigabrt", {}), ("fan", {"pwm": 10})]
            if fault:
                rows.remove(("gpio907-write", {"raw": 1}))  # removed-hook control
        else:
            rows += [("external-signal", {}), ("observed-death", {}), ("work-fenced", {}),
                     ("gpio907-write", {"raw": 1}), ("gpio907-output", {"raw": 1}),
                     ("latch-retained", {}), ("fan", {"pwm": 10})]
    events = [dict(ns=i*(10 if fault and cause == "external-death" else 1),
                   identity=identity, kind=kind, **value) for i, (kind, value) in enumerate(rows)]
    options = dict(cause=cause, identity=identity, off_level=1, death_bound_ns=4)
    if fault:
        with pytest.raises(ValueError):
            verify_cut(events, **options)
    else:
        assert verify_cut(events, **options)["cause"] == cause


@pytest.mark.parametrize("fault", ["late-detection", "pre-arm-write", "post-trigger-enable",
                                   "no-cut-write", "quiet-before-cut", "bare-unarmed",
                                   "unarmed-off-write", "late-enable-write", "late-fence"])
def test_observable_cut_requires_write_and_detection_custody(fault):
    identity = ("am2-s19", "native", "a" * 64, "synthetic-boot")
    ordered = [("armed", {}), ("gpio907-output", {"raw": 1}), ("gpio907-write", {"raw": 0}),
               ("gpio907-output", {"raw": 0}), ("external-signal", {}), ("observed-death", {}),
               ("work-fenced", {}), ("gpio907-write", {"raw": 1}), ("gpio907-output", {"raw": 1}),
               ("latch-retained", {}), ("fan", {"pwm": 10})]
    cause = "external-death"
    if fault == "pre-arm-write":
        ordered.insert(0, ("gpio907-write", {"raw": 1}))
    elif fault == "post-trigger-enable":
        ordered.insert(7, ("gpio907-write", {"raw": 0}))
    elif fault == "no-cut-write":
        del ordered[7]
    elif fault == "quiet-before-cut":
        ordered.insert(7, ("fan", {"pwm": 10}))
    elif fault == "bare-unarmed":
        cause, ordered = "unarmed", [("admission-refused", {})]
    elif fault == "unarmed-off-write":
        cause = "unarmed"
        ordered = [("admission-refused", {}), ("gpio907-write", {"raw": 1}), ("gpio907-output", {"raw": 1})]
    elif fault == "late-enable-write":
        ordered[2], ordered[3] = ordered[3], ordered[2]
    elif fault == "late-fence":
        ordered[6], ordered[7] = ordered[7], ordered[6]
    events = [dict(ns=i + (100 if fault == "late-detection" and i >= 5 else 0), identity=identity,
                   kind=kind, **fields) for i, (kind, fields) in enumerate(ordered)]
    with pytest.raises(ValueError):
        verify_cut(events, cause=cause, identity=identity, off_level=1, death_bound_ns=20)


def test_external_observer_can_sample_the_energized_line_until_the_cut():
    identity = ("am2-s19", "native", "a" * 64, "synthetic-boot")
    rows = [("armed", {}), ("gpio907-output", {"raw": 1}), ("gpio907-write", {"raw": 0}),
            ("gpio907-output", {"raw": 0}), ("gpio907-output", {"raw": 0}),
            ("external-signal", {}), ("gpio907-output", {"raw": 0}), ("observed-death", {}),
            ("work-fenced", {}), ("gpio907-write", {"raw": 1}), ("gpio907-output", {"raw": 1}),
            ("latch-retained", {}), ("fan", {"pwm": 10})]
    events = [dict(ns=i, identity=identity, kind=kind, **fields) for i, (kind, fields) in enumerate(rows)]
    assert verify_cut(events, cause="external-death", identity=identity, off_level=1, death_bound_ns=5)["cut_ns"] == 10
