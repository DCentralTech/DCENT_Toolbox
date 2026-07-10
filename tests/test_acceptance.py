# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Acceptance runner: pure composition + a sim-driven connect→run→PASS/FAIL e2e."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from dcent_toolbox.core.acceptance import (
    AcceptanceInputs,
    AcceptanceStatus,
    profile_for,
    run_acceptance,
)
from dcent_toolbox.core.miner import MinerStatus


def _status(**kw) -> MinerStatus:
    return MinerStatus(**kw)


# ── profile selection (spine board_family) ────────────────────────────────
def test_profile_selection():
    assert profile_for("esp32-s3", "bitaxe").name == "esp"
    assert profile_for("", "bitaxe").name == "esp"
    assert profile_for("am1", "stock").name == "antminer"
    assert profile_for("amlogic", "stock").name == "antminer"
    assert profile_for("cv1835", "vnish").name == "antminer"
    assert profile_for("", "").name == "generic"


# ── verdict is worst-of; absence never fabricates a pass ──────────────────
def test_healthy_miner_passes():
    r = run_acceptance(AcceptanceInputs(
        target="1.2.3.4", board_family="am1", firmware="stock",
        miner_status=_status(hashrate_ghs=13500.0, accepted=100, rejected=1,
                             temps=[62.0, 64.0], fan_speeds=[4200, 4300]),
    ))
    assert r.verdict is AcceptanceStatus.PASS
    assert r.passed is True


def test_zero_hash_fails():
    r = run_acceptance(AcceptanceInputs(
        board_family="am1", firmware="stock",
        miner_status=_status(hashrate_ghs=0.0, temps=[40.0], fan_speeds=[4200]),
    ))
    assert r.verdict is AcceptanceStatus.FAIL
    assert not r.passed
    hashrate = next(c for c in r.checks if c.id == "hashrate")
    assert hashrate.status is AcceptanceStatus.FAIL


def test_over_temp_fails_at_profile_ceiling():
    # antminer ceiling 95; esp ceiling 75 — the same temp is FAIL on ESP, PASS on antminer.
    # accepted>0 supplies the mining evidence (CE-384) so this test stays focused
    # on the thermal dimension; the ESP branch still FAILs on temp regardless.
    hot = _status(hashrate_ghs=1200.0, accepted=100, temps=[80.0])
    esp = run_acceptance(AcceptanceInputs(board_family="esp32-s3", firmware="bitaxe", miner_status=hot))
    ant = run_acceptance(AcceptanceInputs(board_family="am1", firmware="stock", miner_status=hot))
    assert esp.verdict is AcceptanceStatus.FAIL  # 80 >= 75
    assert ant.verdict is AcceptanceStatus.PASS  # 80 < 85 warn threshold


def test_dead_fan_fails():
    r = run_acceptance(AcceptanceInputs(
        board_family="am1", firmware="stock",
        miner_status=_status(hashrate_ghs=13500.0, temps=[60.0]),
        deep_diag=SimpleNamespace(dead_fans=2, health_score=70, board_temps=[]),
    ))
    fans = next(c for c in r.checks if c.id == "fans")
    assert fans.status is AcceptanceStatus.FAIL
    assert r.verdict is AcceptanceStatus.FAIL


def test_health_score_thresholds():
    def verdict(score):
        # accepted>0 supplies mining evidence (CE-384) so this stays focused
        # on the health-score dimension.
        return run_acceptance(AcceptanceInputs(
            board_family="am1", firmware="stock",
            miner_status=_status(hashrate_ghs=13500.0, accepted=100, temps=[60.0]),
            deep_diag=SimpleNamespace(dead_fans=0, health_score=score, board_temps=[]),
        )).verdict
    assert verdict(95) is AcceptanceStatus.PASS   # >= 85
    assert verdict(70) is AcceptanceStatus.WARN   # 60..84
    assert verdict(40) is AcceptanceStatus.FAIL   # < 60


def test_forensics_and_mining_proof_composition():
    crit = run_acceptance(AcceptanceInputs(
        board_family="am2", firmware="dcentos",
        miner_status=_status(hashrate_ghs=100000.0, temps=[60.0]),
        forensics=SimpleNamespace(severity_counts={"critical": 1, "high": 0, "medium": 0}),
    ))
    assert crit.verdict is AcceptanceStatus.FAIL

    partial = run_acceptance(AcceptanceInputs(
        board_family="am2", firmware="dcentos",
        miner_status=_status(hashrate_ghs=100000.0, temps=[60.0]),
        mining_proof=SimpleNamespace(status=SimpleNamespace(value="partial")),
    ))
    assert partial.verdict is AcceptanceStatus.WARN

    proven = run_acceptance(AcceptanceInputs(
        board_family="am2", firmware="dcentos",
        miner_status=_status(hashrate_ghs=100000.0, temps=[60.0]),
        mining_proof=SimpleNamespace(status=SimpleNamespace(value="proven")),
    ))
    assert proven.verdict is AcceptanceStatus.PASS


def test_hashrate_without_shares_or_proof_is_warn_not_pass():
    # CE-384: a self-reported hashrate with zero accepted shares and no mining
    # proof must cap at WARN, never a clean PASS. accepted>0 OR a proven
    # mining proof restores PASS.
    base = dict(board_family="am1", firmware="stock")
    warn = run_acceptance(AcceptanceInputs(**base,
        miner_status=_status(hashrate_ghs=13500.0, accepted=0, temps=[60.0], fan_speeds=[4200])))
    assert warn.verdict is AcceptanceStatus.WARN
    assert not warn.passed
    assert next(c for c in warn.checks if c.id == "mining_evidence").status is AcceptanceStatus.WARN
    ok = run_acceptance(AcceptanceInputs(**base,
        miner_status=_status(hashrate_ghs=13500.0, accepted=1, temps=[60.0], fan_speeds=[4200])))
    assert ok.verdict is AcceptanceStatus.PASS
    proof = run_acceptance(AcceptanceInputs(**base,
        miner_status=_status(hashrate_ghs=13500.0, accepted=0, temps=[60.0], fan_speeds=[4200]),
        mining_proof=SimpleNamespace(status=SimpleNamespace(value="proven"))))
    assert proof.verdict is AcceptanceStatus.PASS


def test_missing_required_evidence_is_warn_not_pass():
    # no telemetry at all: reachable FAILs and required hashrate/thermal WARN.
    r = run_acceptance(AcceptanceInputs(board_family="am1", firmware="stock"))
    assert r.verdict is AcceptanceStatus.FAIL  # reachable fail dominates
    ids = {c.id: c.status for c in r.checks}
    assert ids["reachable"] is AcceptanceStatus.FAIL
    assert ids["hashrate"] is AcceptanceStatus.WARN  # required, no evidence
    assert ids["thermal"] is AcceptanceStatus.WARN


def test_seized_fan_fails_on_live_telemetry():
    # 3 of 4 fans stopped while one spins = a seized-fan thermal hazard; the
    # live miner_status path (no deep_diag) must FAIL, not PASS on "1 spinning".
    r = run_acceptance(AcceptanceInputs(
        board_family="am1", firmware="stock",
        miner_status=_status(hashrate_ghs=13500.0, temps=[70.0], fan_speeds=[0, 0, 0, 3000]),
    ))
    fans = next(c for c in r.checks if c.id == "fans")
    assert fans.status is AcceptanceStatus.FAIL
    assert r.verdict is AcceptanceStatus.FAIL


def test_unknown_device_class_never_clean_pass():
    # A fully-healthy-looking but UNIDENTIFIED device must not earn a green go —
    # the generic profile applies the most-lenient thermal ceiling.
    r = run_acceptance(AcceptanceInputs(
        board_family="", firmware="",
        miner_status=_status(hashrate_ghs=500.0, temps=[82.0], fan_speeds=[3000]),
    ))
    assert r.profile == "generic"
    assert r.verdict is AcceptanceStatus.WARN  # capped, never PASS
    assert not r.passed
    assert any(c.id == "device_class" for c in r.checks)


def test_hw_errors_downgrade_a_nominal_hashrate():
    # A chip claiming hashrate while spewing hardware errors with 0 accepted
    # shares must not be a clean PASS.
    r = run_acceptance(AcceptanceInputs(
        board_family="am1", firmware="stock",
        miner_status=_status(hashrate_ghs=500.0, accepted=0, hw_errors=999999,
                             temps=[60.0], fan_speeds=[4200]),
    ))
    hw = next(c for c in r.checks if c.id == "hw_errors")
    assert hw.status is AcceptanceStatus.WARN
    assert r.verdict is not AcceptanceStatus.PASS


def test_report_to_dict_shape():
    r = run_acceptance(AcceptanceInputs(
        target="1.2.3.4", board_family="am1", firmware="stock",
        # accepted>0 supplies mining evidence (CE-384) so the verdict is a clean PASS.
        miner_status=_status(hashrate_ghs=13500.0, accepted=100, temps=[60.0], fan_speeds=[4200]),
    ))
    d = r.to_dict()
    assert d["schema_version"] == 1
    assert d["kind"] == "acceptance_report"
    assert d["verdict"] == "pass"
    assert d["passed"] is True
    assert d["profile"] == "antminer"
    assert isinstance(d["checks"], list) and d["checks"]
    assert set(d["counts"]) == {"pass", "warn", "fail", "skip", "unknown"}


# ── connect → run → PASS/FAIL end-to-end against the simulator ─────────────
@pytest.mark.asyncio
async def test_acceptance_over_sim_healthy_bitaxe_passes():
    from dcent_toolbox.backends.bitaxe import BitAxeBackend
    from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake
    from dcent_toolbox.simulators import MockMinerDevice, default_profile

    profile = default_profile("bitaxe-gamma")
    async with MockMinerDevice(profile) as dev:
        miner = Miner(ip=dev.http_authority, make=MinerMake.BITAXE, firmware=FirmwareType.BITAXE)
        status = await BitAxeBackend().get_status(miner)
    report = run_acceptance(AcceptanceInputs(
        target=profile.key, board_family=profile.board_family,
        board_target=profile.board_target, firmware=profile.firmware, miner_status=status,
    ))
    assert report.passed is True
    assert report.verdict is AcceptanceStatus.PASS


@pytest.mark.asyncio
async def test_acceptance_over_sim_zero_hash_bitaxe_fails():
    from dcent_toolbox.backends.bitaxe import BitAxeBackend
    from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake
    from dcent_toolbox.simulators import MockMinerDevice, default_profile

    profile = default_profile("bitaxe-gamma").degraded("zero-hash")
    async with MockMinerDevice(profile) as dev:
        miner = Miner(ip=dev.http_authority, make=MinerMake.BITAXE, firmware=FirmwareType.BITAXE)
        status = await BitAxeBackend().get_status(miner)
    report = run_acceptance(AcceptanceInputs(
        target=profile.key, board_family=profile.board_family,
        firmware=profile.firmware, miner_status=status,
    ))
    assert report.verdict is AcceptanceStatus.FAIL
