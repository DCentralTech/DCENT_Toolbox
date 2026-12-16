"""Safety-cap enforcement at the CLI surface.

Phase 3 C2 (hardware-safety hardening) wires two load-bearing caps into
the CLI argparse layer so an operator (or an automation script that
forgot the wizard layer) cannot push past the hard limits even if they
shell out to ``dcent`` directly:

  * ``--voltage`` (passed to ``dcent tune set``) must be rejected at
    >14500 mV with an error message that names the cap. 14500 mV is the
    cross-platform AM2/AM3/CV1835 absolute ceiling (re-armada-class
    silicon + BM136x/BM137x), shared by the wizard layer and the
    dcentrald [autotune.power_target] PI controller.
  * ``--percent`` (passed to ``dcent fan set``) must either refuse
    raises above 30% on home units OR continue to honor the existing
    ``--force`` gate (CLI gate is sufficient — home-unit detection is
    currently wizard-only). The ``fan ≤30 in home mode`` invariant
    lives in the wizard. The CLI cap is captured here as ``xfail`` with
    reason so the orchestrator can flip it when C2's CLI fan-cap lands.

These tests run argparse-level — no subprocess, no live miner, no
filesystem writes outside ``tmp_path`` (none used here).

NB: these tests target BEHAVIOR Phase-engineering review C2 is implementing in
parallel. If the cap isn't wired yet, the voltage tests will fail; the
orchestrator will reconcile in Phase 5.
"""

from __future__ import annotations

import argparse
import io

import pytest

from dcent_toolbox.cli.commands import tune as tune_cmd
from dcent_toolbox.cli.commands import fan as fan_cmd


# ---------------------------------------------------------------------------
# voltage hard cap — 14500 mV
# ---------------------------------------------------------------------------


def _build_tune_parser() -> argparse.ArgumentParser:
    """Build the same argparse tree ``dcent tune ...`` registers.

    We don't call ``cli.app.main`` here — that would also load the
    banner, subparsers for the whole CLI, and `register_all`. Going
    straight at ``tune.register(subparsers)`` is faster and isolates
    the test to the tune surface.
    """
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    tune_cmd.register(sub)
    return parser


def _parse_tune_set_voltage(parser: argparse.ArgumentParser, voltage_mv: str):
    """Drive ``dcent tune set <ip> --voltage <mv>`` through argparse."""
    return parser.parse_args(
        ["tune", "set", "192.168.1.10", "--voltage", str(voltage_mv)]
    )


def test_tune_set_voltage_rejects_above_14500_mv(capsys):
    """``--voltage 14600`` (above the hard cap) must fail with a clear
    error that names the cap.

    Implementation contract (Phase 3 C2): the cap can be enforced via
    an argparse ``type=`` callable (raises ArgumentTypeError) OR via a
    pre-dispatch validator that calls ``parser.error(...)`` / prints to
    stderr + exits 2 / raises SystemExit. Any of those is acceptable.
    """
    parser = _build_tune_parser()

    with pytest.raises(SystemExit) as excinfo:
        ns = _parse_tune_set_voltage(parser, "14600")
        # If argparse type= didn't trigger SystemExit, the dispatcher
        # may enforce the cap inside run_set. Drive it that way as a
        # fallback so the test reports the right failure mode.
        if hasattr(ns, "func"):
            ns.func(ns)

    assert excinfo.value.code != 0, (
        "--voltage 14600 should exit non-zero; got exit code "
        f"{excinfo.value.code!r}"
    )

    captured = capsys.readouterr()
    combined = (captured.err + captured.out).lower()
    assert ("14500" in combined) or ("hard cap" in combined), (
        "voltage-cap error must name '14500' or 'hard cap' so the "
        "operator can find the cap in docs/tunables; got:\n"
        f"  stdout={captured.out!r}\n  stderr={captured.err!r}"
    )


def test_tune_set_voltage_accepts_at_or_below_14500_mv():
    """``--voltage 14500`` (exactly at the cap) must NOT be rejected
    by the cap. Downstream steps (network contact, dispatch) may still
    fail for unrelated reasons; we only assert the cap itself does not
    fire here.
    """
    parser = _build_tune_parser()

    try:
        ns = parser.parse_args(
            ["tune", "set", "192.168.1.10", "--voltage", "14500", "--dry-run"]
        )
    except SystemExit as exc:  # pragma: no cover - diagnostic only
        pytest.fail(
            f"--voltage 14500 must not be rejected at the cap layer; "
            f"argparse exited with {exc.code!r}"
        )

    # We don't run ns.func(ns) here — that may hit network code or
    # other dispatch paths the safety-cap test isn't responsible for.
    # The contract is: argparse accepted it.
    assert getattr(ns, "voltage", None) in ("14500", 14500), (
        f"expected voltage='14500' on accepted namespace; got "
        f"{getattr(ns, 'voltage', None)!r}"
    )


def test_tune_set_voltage_well_below_cap_accepted():
    """Sanity-check that the cap isn't accidentally rejecting normal
    values (e.g., 1200 mV for a BM1387 S9 board).
    """
    parser = _build_tune_parser()
    try:
        ns = parser.parse_args(
            ["tune", "set", "192.168.1.10", "--voltage", "1200", "--dry-run"]
        )
    except SystemExit as exc:  # pragma: no cover - diagnostic only
        pytest.fail(
            f"--voltage 1200 must not be rejected; argparse exited "
            f"with {exc.code!r}"
        )
    assert getattr(ns, "voltage", None) in ("1200", 1200)


# ---------------------------------------------------------------------------
# fan ≤30% on home units
# ---------------------------------------------------------------------------


def test_fan_set_above_30_percent_warns_on_home_unit_or_at_least_flags_it(
    capsys, monkeypatch
):
    """``dcent fan set --percent 50`` against a home-unit target must
    either:

      (a) emit a warning string mentioning the ≤30 cap / "home unit", or
      (b) refuse without ``--force`` (existing safety gate).

    Wired into `dcent fan set` (W2 production-blocker closeout, 2026-06-02):
    the CLI-layer home-unit cap (`_emit_home_unit_fan_cap_if_needed`) refuses
    >30% on a known home unit (lab unit/XIL by IP or MAC) before any contact,
    naming the cap + `--force`. Previously ``xfail`` (wizard-only).

    Home-unit identity is config-driven (REL-03 privacy refactor): the shipped
    default is empty, so the operator opts a unit in via
    ``DCENT_HOME_UNIT_IPS``. We set it here so the cap is exercised.
    """
    monkeypatch.setenv("DCENT_HOME_UNIT_IPS", "203.0.113.25")

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    fan_cmd.register(sub)

    # Drive argparse — should succeed at parse time (no cap there).
    ns = parser.parse_args(
        ["fan", "set", "203.0.113.25", "--percent", "50", "--dry-run"]
    )

    assert ns.percent == 50

    # Try to run the dry-run plan; intercept stderr/stdout. The wizard
    # / CLI layer should mention "30" or "home" in either output.
    try:
        if hasattr(ns, "func"):
            ns.func(ns)
    except SystemExit:
        # Refusal-without-force is acceptable.
        pass
    except Exception:
        # Network/SSH path is mocked off — any exception means we hit
        # a code path that wasn't supposed to be reached in a dry-run.
        # Treat as "did not enforce".
        pass

    captured = capsys.readouterr()
    combined = (captured.err + captured.out).lower()

    assert (
        ("30" in combined and ("home" in combined or "cap" in combined))
        or "--force" in combined
    ), (
        "fan set --percent 50 should either name the ≤30 home-unit "
        "cap or require --force; got:\n"
        f"  stdout={captured.out!r}\n  stderr={captured.err!r}"
    )


def test_fan_set_argparse_accepts_percent_below_30():
    """Sanity check — ``--percent 25`` must be accepted by argparse so
    the home-unit cap, when wired, doesn't accidentally regress to
    rejecting normal home-mode values.
    """
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    fan_cmd.register(sub)

    ns = parser.parse_args(
        ["fan", "set", "203.0.113.25", "--percent", "25", "--dry-run"]
    )
    assert ns.percent == 25
