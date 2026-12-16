# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Regression pins for the 2026-06-18 public-beta release-readiness fixes.

These pin the verified beta-blocker / harden fixes from
internal development notes so they cannot silently regress.
Findings referenced by id (see that dir's INDEX.md / FINDINGS.json).
"""

from __future__ import annotations

import inspect
import re
import sys
import tomllib
from pathlib import Path

import pytest

_PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


# --- A2c-1: paramiko must be a CORE dependency (Windows install has a transport) ---

def test_a2c1_paramiko_is_core_dependency():
    data = tomllib.loads(_PYPROJECT.read_text(encoding="utf-8"))
    core = data["project"]["dependencies"]
    assert any(dep.lower().startswith("paramiko") for dep in core), (
        "paramiko MUST be a core dependency so the published package "
        "(notably on Windows) has a working SSH transport for `dcent install` (A2c-1)."
    )


def test_a2c1_transport_available_helper_reports_paramiko():
    from dcent_toolbox.transport import ssh as ssh_mod

    available, detail = ssh_mod.ssh_transport_available()
    assert isinstance(available, bool)
    assert isinstance(detail, str) and detail
    if ssh_mod.HAS_PARAMIKO:
        assert available is True
        assert "paramiko" in detail


def test_a2c1_transport_available_reports_unavailable(monkeypatch):
    from dcent_toolbox.transport import ssh as ssh_mod

    monkeypatch.setattr(ssh_mod, "HAS_PARAMIKO", False)
    monkeypatch.setattr(ssh_mod, "find_node_tool", lambda name: None)
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: None)
    available, detail = ssh_mod.ssh_transport_available()
    assert available is False
    assert "No SSH transport" in detail


# --- A2c-3: the node EXEC path must set the MSYS argv opt-out (parity w/ upload) ---

def test_a2c3_node_exec_sets_msys_arg_conv_excl():
    from dcent_toolbox.transport import ssh as ssh_mod

    src = inspect.getsource(ssh_mod._node_ssh_exec)
    assert "MSYS2_ARG_CONV_EXCL" in src and "MSYS_NO_PATHCONV" in src, (
        "Node exec path must opt out of MSYS argv path-mangling like the upload path (A2c-3)."
    )


# --- A2c-5: fail-closed size/chmod verify commands must shell-quote remote paths ---

def test_a2c5_quote_remote_path_defangs_spaces_and_quotes():
    from dcent_toolbox.transport.ssh import _quote_remote_path

    assert _quote_remote_path("/tmp/a b") == "'/tmp/a b'"
    # single quotes are escaped, not left to break out of the quoting
    assert "'\\''" in _quote_remote_path("/tmp/x'y")


def test_a2c5_ssh_session_verify_commands_quote_paths():
    from dcent_toolbox.transport import ssh_session as sess

    for fn in (sess.SSHSession._verify_remote_size, sess.SSHSession._robust_upload_no_sftp):
        src = inspect.getsource(fn)
        if "wc -c" in src or "chmod" in src:
            assert "_quote_remote_path(remote_path)" in src, (
                f"{fn.__qualname__} must shell-quote remote_path in fail-closed verify cmds (A2c-5)."
            )


# --- A2d-1: TUI install wizard must forward yes=True on the EXECUTE phase ---

def test_a2d1_install_wizard_execute_forwards_yes():
    from dcent_toolbox.tui.widgets.install_wizard import InstallWizard

    src = inspect.getsource(InstallWizard._run_execute)
    assert '"yes": True' in src, (
        "Install wizard execute must pass yes=True or the CLI returns "
        "confirmation_required and the NAND flash never runs (A2d-1)."
    )


# --- A2d-2: shared ProofLadderConfirm must inject yes=True on execute ---

def test_a2d2_proof_ladder_confirm_execute_injects_yes():
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    src = inspect.getsource(ProofLadderConfirm._run_execute_phase)
    assert '"yes": True' in src, (
        "ProofLadderConfirm execute must inject yes=True so palette/device-menu/"
        "fleet-ops installs actually run instead of silently no-op'ing (A2d-2)."
    )


# --- A1b-S9-1: am1/S9 must NOT be false-blocked by the BHB EEPROM preamble gate ---

def test_a1b_s9_1_am1_eeprom_preamble_skipped():
    from dcent_toolbox.core.preflight import MinerState, check_hardware_identity

    # On S9 (am1), 0x50 holds PIC data (a non-04/05 first byte), NOT a BHB EEPROM.
    st = MinerState(model="Antminer S9", eeprom_probe={"0x50": "a1 b2 c3 d4"})
    checks = check_hardware_identity(st)
    blockers = [
        c for c in checks
        if c.severity.name == "BLOCKER" and "EEPROM" in c.label and "untrusted" in c.label
    ]
    assert not blockers, f"am1/S9 must not be EEPROM-preamble-blocked: {[c.label for c in blockers]}"


def test_a1b_s9_1_model_only_s19_never_inherits_legacy_eeprom_bypass():
    from dcent_toolbox.core.preflight import MinerState, check_hardware_identity

    st = MinerState(model="Antminer S19", eeprom_probe={"0x50": "a1 b2 c3 d4"})
    checks = check_hardware_identity(st)

    assert any(
        c.severity.name == "BLOCKER"
        and c.label == "EEPROM at 0x50 untrusted header"
        for c in checks
    )


def test_a1b_s9_1_non_am1_untrusted_eeprom_still_blocks():
    from dcent_toolbox.core.preflight import (
        MinerState,
        check_hardware_identity,
        detect_board_family,
    )

    st = MinerState(
        model="Antminer S19j Pro",
        hwid="am2-s19jpro-zynq",
        eeprom_probe={"0x50": "a1 b2 c3 d4"},
    )
    assert detect_board_family(st) != "am1"
    checks = check_hardware_identity(st)
    blockers = [c for c in checks if c.severity.name == "BLOCKER" and "untrusted header" in c.label]
    assert blockers, "non-am1 untrusted EEPROM header must still BLOCK (gate not weakened)"


# --- A1a-2: S9 first-cold-boot verify budget must be wide enough ---

def test_a1a2_stock_s9_boot_verify_budget_widened():
    from dcent_toolbox.core import stock_installer

    fresh_src = inspect.getsource(stock_installer.install_stock_to_dcentos)
    resume_src = inspect.getsource(stock_installer.resume_stock_carrier_phase2)
    assert "_execute_carrier_phase2(" in fresh_src, (
        "install_stock_to_dcentos must delegate phase-2 verification to _execute_carrier_phase2 (A1a-2)."
    )
    assert "_execute_carrier_phase2(" in resume_src, (
        "resume_stock_carrier_phase2 must delegate phase-2 verification to _execute_carrier_phase2 (A1a-2)."
    )

    exec_src = inspect.getsource(stock_installer._execute_carrier_phase2)
    wait_m = re.search(r"asyncio\.sleep\((\d+)\)", exec_src)
    assert wait_m and int(wait_m.group(1)) == 60, (
        "S9 first-cold-boot verify must preserve the initial 60-second boot wait (A1a-2)."
    )
    m = re.search(
        r"_verify_stock_dcentos_boot\(.*?attempts=(\d+).*?poll_interval_s=([\d.]+)",
        exec_src,
        re.S,
    )
    assert m and int(m.group(1)) >= 8, (
        "S9 first-cold-boot verify budget must be >= 8 attempts so a slow boot "
        "is not false-negatived as a failed install (A1a-2)."
    )
    assert int(m.group(1)) == 12 and float(m.group(2)) == 20.0, (
        "S9 first-cold-boot verify budget must pin the observed 12 attempts at 20.0s (A1a-2)."
    )
    assert wait_m.start() < m.start(), (
        "Initial 60-second wait must precede _verify_stock_dcentos_boot polling (A1a-2)."
    )


# --- A2b-02: freq_tuner must validate voltage before any write ---

def test_a2b02_freq_tuner_refuses_overrange_voltage():
    import asyncio

    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.unlocks.freq_tuner import apply_custom

    miner = Miner(ip="10.0.0.1", model="Antminer S9")
    # 2000 cV = 20.00V — far over the S9 rail; must be refused BEFORE any SSH.
    res = asyncio.run(apply_custom(miner, voltage="2000"))
    assert res.success is False
    assert "outside safe range" in res.message.lower()


# --- A2d-3: TUI install wrapper must not mislabel a no-op as a destructive write ---

def test_a2d3_install_wrapper_uses_envelope_and_conditional_contact():
    from dcent_toolbox.tui.tools.wrappers import install as inst

    src = inspect.getsource(inst._run_install)
    assert "parse_envelope_and_rows" in src, "wrapper must parse the envelope (A2d-3)"
    assert "envelope=envelope" in src, "wrapper must pass envelope to derive_states (A2d-3)"
    # The old unconditional 'none if plan_only else destructive' must be gone.
    assert 'device_contact="none" if plan_only else "destructive"' not in src


# --- A1b-L3-1: am2/am3 unprobed EEPROM must WARN, not fail open silently ---

def test_a1b_l3_1_am2_unprobed_eeprom_warns():
    from dcent_toolbox.core.preflight import MinerState, check_hardware_identity

    st = MinerState(
        model="Antminer S19j Pro",
        hwid="am2-s19jpro-zynq",
        has_i2c_tools="no",          # i2c tools absent -> EEPROM gate could not run
        dspic_probe={"0x22": ""},    # a real am2 target always carries dsPIC keys
    )
    checks = check_hardware_identity(st)
    warns = [
        c for c in checks
        if c.severity.name == "WARNING" and "EEPROM identity not probed" in c.label
    ]
    assert warns, "am2 with no readable EEPROM + i2c tools absent must WARN (A1b-L3-1)"


# --- A1a-4: the MAC-rediscovery sweep must have an aggregate wall-clock budget ---

def test_a1a4_rediscover_has_wallclock_budget():
    from dcent_toolbox.core import installer

    src = inspect.getsource(installer._rediscover_dcentos_by_mac)
    assert "monotonic()" in src and "break" in src, (
        "_rediscover_dcentos_by_mac must bound the probe sweep with an aggregate "
        "wall-clock deadline (A1a-4)."
    )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
