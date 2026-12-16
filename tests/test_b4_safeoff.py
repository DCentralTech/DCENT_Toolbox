"""Ordering checks for owner fault traces on one device-boundary clock."""

import pytest


def check_fault(events, initial_pwm, *, confirmed):
    times = [e[0] for e in events]
    if not times or any(a >= b for a, b in zip(times, times[1:])):
        raise ValueError("ambiguous event order")
    if not 0 <= initial_pwm <= 30:
        raise ValueError("initial home PWM")
    seen = set()
    pwm = initial_pwm
    raised = False
    failed_cuts = 0
    pending_cut = False
    for _, name, value in events:
        if name == "revoke":
            if not {"work", "fault"} <= seen:
                raise ValueError("no active work to revoke")
        elif name == "work" and "revoke" in seen:
            raise ValueError("dispatch after revoke")
        elif name == "cut-command":
            if "revoke" not in seen:
                raise ValueError("cut without work fence")
            pending_cut = True
        elif name == "cut-readback":
            if not pending_cut or value != "off":
                raise ValueError("unknown cutoff")
            pending_cut = False
        elif name == "cut-failed":
            if not pending_cut or "cut-readback" in seen:
                raise ValueError("failure without an outstanding cut")
            pending_cut = False
            failed_cuts += 1
        elif name == "terminal-closeout":
            if failed_cuts < 3:
                raise ValueError("terminal disposition before three failed cuts")
        elif name == "fan":
            if value > 30 or value < 0:
                raise ValueError("home PWM outside cap")
            if value > pwm and "cut-readback" not in seen:
                raise ValueError("fan increase before cutoff")
            if value < pwm and "cut-readback" not in seen:
                raise ValueError("quieter cooling before confirmed cutoff")
            raised |= value > pwm
            pwm = value
        elif name == "owner-close" and "cut-readback" not in seen:
            raise ValueError("owner released before cutoff")
        elif name == "safe-off" and not {"cut-readback", "owner-close"} <= seen:
            raise ValueError("SafeOff reported before closure")
        seen.add(name)
    if failed_cuts >= 3 and "terminal-closeout" not in seen:
        raise ValueError("three failed cuts without terminal closeout")
    if not {"work", "fault", "revoke", "cut-command", "fan-demand"} <= seen:
        raise ValueError("incomplete fault event set")
    demand = [value for _, name, value in events if name == "fan-demand"]
    if not any(v > initial_pwm for v in demand):
        raise ValueError("demand does not exercise a raise")
    if confirmed:
        if not raised or not {"cut-readback", "owner-close", "safe-off"} <= seen:
            raise ValueError("incomplete clean shutdown")
    elif raised or seen.intersection({"cut-readback", "safe-off", "owner-close", "restart"}) or "supervision-retained" not in seen:
        raise ValueError("uncertain cutoff requires supervision")


def test_fault_trace_order_and_pwm_mutations():
    positive = [(0, "work", 1), (1, "fault", "tach-zero"), (2, "fan-demand", 30),
                (3, "revoke", None), (4, "cut-command", None), (5, "cut-readback", "off"),
                (6, "fan", 30), (7, "owner-close", None), (8, "safe-off", None)]
    check_fault(positive, 15, confirmed=True)
    for bad in (positive[:4] + [(3.5, "fan", 20)] + positive[4:],
                positive[:6] + [(6, "fan", 31)] + positive[7:],
                [e for e in positive if e[1] != "cut-readback"],
                [e for e in positive if e[1] != "owner-close"]):
        with pytest.raises(ValueError):
            check_fault(bad, 15, confirmed=True)
    unresolved = positive[:5] + [(5, "fan", 15), (6, "supervision-retained", True)]
    check_fault(unresolved, 15, confirmed=False)
    with pytest.raises(ValueError):
        check_fault(unresolved + [(7, "restart", True)], 15, confirmed=False)
    with pytest.raises(ValueError, match="quieter cooling"):
        check_fault(positive[:5] + [(5, "fan", 12), (6, "supervision-retained", True)], 15, confirmed=False)
    check_fault(positive[:7] + [(6.5, "fan", 12)] + positive[7:], 15, confirmed=True)


def test_three_failed_cuts_transfer_terminal_closeout_with_work_still_fenced():
    events = [(0, "work", 1), (1, "fault", "curtailment"), (2, "fan-demand", 30), (3, "revoke", None)]
    for index in range(3):
        events.extend([(4 + 2 * index, "cut-command", None), (5 + 2 * index, "cut-failed", None)])
    terminal = [(10, "terminal-closeout", None), (11, "supervision-retained", True)]
    check_fault(events + terminal, 15, confirmed=False)
    with pytest.raises(ValueError, match="without terminal"):
        check_fault(events + terminal[1:], 15, confirmed=False)
    with pytest.raises(ValueError, match="before three"):
        check_fault(events[:-2] + terminal, 15, confirmed=False)
    with pytest.raises(ValueError, match="dispatch after revoke"):
        check_fault(events + terminal + [(12, "work", 1)], 15, confirmed=False)
