# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent simulate` — offline fake-miner harness (connect → run → PASS/FAIL).

These prove the mission's hardware-independence loop works end to end: a real
transport read against a loopback simulator, all offline. The AxeOS self-test
also exercises the BitAxe GH/s hashrate contract through the whole chain.
"""

from __future__ import annotations

import argparse
import asyncio
import json

import pytest

from dcent_toolbox.cli.commands import simulate as cmd
from dcent_toolbox.simulators import build_default_profiles


def _ns(**over) -> argparse.Namespace:
    base = dict(
        target="am1-s9", health="healthy", host="127.0.0.1", port=0,
        self_test=False, duration=None, list_targets=False, output_format="table",
    )
    base.update(over)
    return argparse.Namespace(**base)


# ── list-targets ────────────────────────────────────────────────────────────
def test_list_targets_json(capsys):
    assert cmd.run(_ns(list_targets=True, output_format="json")) == 0
    out = json.loads(capsys.readouterr().out)
    targets = {t["target"] for t in out["targets"]}
    assert {
        "am1-s9", "amlogic-s21", "bitaxe-gamma",
        "whatsminer-m60s", "avalon-q-k230", "avalon-mini3",
    } <= targets
    # every listed target carries a dialect + asic
    assert all(t["dialect"] in ("cgminer", "btminer", "axeos") and t["asic"] for t in out["targets"])


def test_list_targets_table(capsys):
    assert cmd.run(_ns(list_targets=True)) == 0
    assert "am1-s9" in capsys.readouterr().out


# ── self-test: CGMiner device (real transport → shared shape) ───────────────
def test_self_test_cgminer_passes(capsys):
    rc = cmd.run(_ns(target="am1-s9", self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["verdict"] == "PASS"
    names = {c["name"]: c["ok"] for c in out["checks"]}
    assert names["summary-reachable"]
    assert names["identity-coherent"]
    assert names["hashrate-ghs-contract"]   # GH/s read verbatim, no 1000x error
    assert names["board-count"]


def test_self_test_cgminer_s19_hashrate_contract(capsys):
    # 104 TH/s device: the GH/s value must survive the whole real read chain.
    rc = cmd.run(_ns(target="am2-s19jpro-zynq", self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["verdict"] == "PASS"
    hr = next(c for c in out["checks"] if c["name"] == "hashrate-ghs-contract")
    assert hr["ok"] and "104000" in hr["detail"]


# ── self-test: AxeOS device (exercises the BitAxe GH/s fix end-to-end) ──────
def test_self_test_axeos_passes(capsys):
    rc = cmd.run(_ns(target="bitaxe-gamma", self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["verdict"] == "PASS"
    names = {c["name"]: c["ok"] for c in out["checks"]}
    assert names["identity-coherent"]
    assert names["hashrate-ghs-contract"]      # 1200 GH/s read as 1200, not 1.2
    assert names["axeos-fingerprint-marker"]


def test_self_test_btminer_passes_readonly(capsys):
    rc = cmd.run(_ns(target="whatsminer-m60s", self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["verdict"] == "PASS"
    names = {c["name"]: c["ok"] for c in out["checks"]}
    assert names["identity-coherent"]
    assert names["hashrate-ghs-contract"]
    assert names["board-count"]
    assert names["readonly-write-denied"]


# ── self-test: degraded + dead ──────────────────────────────────────────────
def test_self_test_zero_hash_is_still_wire_coherent(capsys):
    # zero-hash is a HEALTH condition, not a wire fault: the sim still answers
    # coherently, so the wire self-test passes (health is `dcent accept`'s job).
    rc = cmd.run(_ns(target="am1-s9", health="zero-hash", self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["verdict"] == "PASS"


def test_self_test_dead_device_fails(capsys):
    rc = cmd.run(_ns(target="am1-s9", health="dead", self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["verdict"] == "FAIL"


def test_self_test_table_output(capsys):
    rc = cmd.run(_ns(target="am1-s9", self_test=True))
    out = capsys.readouterr().out
    assert rc == 0
    assert "PASS" in out and "hashrate-ghs-contract" in out


# ── error handling ──────────────────────────────────────────────────────────
def test_unknown_target_returns_1(capsys):
    assert cmd.run(_ns(target="no-such-board", self_test=True)) == 1


# ── serve mode binds a fixed port (bounded via --duration) ──────────────────
def test_serve_honors_fixed_port_and_stops(capsys):
    # Pick a free ephemeral port, then ask the sim to bind exactly it.
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    free_port = s.getsockname()[1]
    s.close()

    rc = cmd.run(_ns(target="am1-s9", port=free_port, duration=0.05))
    assert rc == 0
    assert str(free_port) in capsys.readouterr().out


# ── registration + lifecycle drift consistency ──────────────────────────────
def test_registered_and_meta_classified():
    from dcent_toolbox.core import lifecycle as lc

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    cmd.register(sub)
    assert "simulate" in sub.choices
    # it is a meta (non-device-lifecycle) command, so classify is empty but it
    # must be declared in META_COMMANDS (the drift gate requires one or the other)
    assert lc.classify_command("simulate") == ()
    assert lc.is_meta_command("simulate")


# ── EVERY supported simulated SKU passes its wire self-test ─────────────────
@pytest.mark.parametrize(
    "profile", build_default_profiles(), ids=lambda p: p.board_target,
)
def test_every_default_profile_self_tests_pass(profile, capsys):
    rc = cmd.run(_ns(target=profile.board_target, self_test=True, output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0, f"{profile.board_target} self-test FAILED: {out}"
    assert out["verdict"] == "PASS"
    # the GH/s hashrate contract holds for every SKU (the bitaxe-1000x guard)
    hr = next(c for c in out["checks"] if c["name"] == "hashrate-ghs-contract")
    assert hr["ok"]


def test_mission_supported_matrix_has_sim_profiles():
    targets = {p.board_target for p in build_default_profiles()}
    # Every mission-supported Antminer SKU (S9/S15/S17/S19/S19 Pro/S19j Pro/
    # S21/S21 Pro/S21 XP) has an offline simulate profile.
    required_antminer = {
        "am1-s9", "am1-s15", "am2-s17", "am2-s19", "am2-s19pro",
        "am2-s19jpro-zynq", "amlogic-s21", "amlogic-s21pro", "amlogic-s21xp",
    }
    assert required_antminer <= targets, f"missing: {required_antminer - targets}"
    # Every mission-supported Bitaxe model EXCEPT GT (no catalog row yet —
    # internal GT != public Gamma; needs a spine row before a profile).
    required_bitaxe = {
        "bitaxe-max", "bitaxe-ultra", "bitaxe-supra", "bitaxe-gamma",
        "bitaxe-hex-ultra", "bitaxe-hex-supra",
    }
    assert required_bitaxe <= targets, f"missing: {required_bitaxe - targets}"
    required_research_preview = {"whatsminer-m60s", "avalon-q-k230", "avalon-nano3", "avalon-mini3"}
    assert required_research_preview <= targets, f"missing: {required_research_preview - targets}"


# ── the underlying server honors a fixed bind port ──────────────────────────
def test_mock_cgminer_server_fixed_port():
    from dcent_toolbox.simulators import MockCgminerServer, default_profile

    async def _check():
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        async with MockCgminerServer(default_profile("am1-s9"), port=port) as srv:
            assert srv.port == port

    asyncio.run(_check())
