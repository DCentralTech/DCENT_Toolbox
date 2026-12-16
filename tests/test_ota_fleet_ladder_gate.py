"""OTA-2 INTERIM (2026-11-05): the S9-UBOOT-LADDER posture gate on the fleet
A/B OTA rail (`dcent ota update-fleet`).

The adversarial report (internal development notes
finding ADV-OTA-2, fix item 3's interim half) ranks the ladderless-stock-
U-Boot bad-boot exposure HIGH because the fleet rail multiplies one
verified-but-unbootable image into N docked units, and the on-device
sysupgrade deliberately never gates (its contract is inform-not-block).

These tests pin the INTERIM fix at the rail:

* refusal (blocked, no write) when the posture is UNKNOWN (probe failed,
  raised, returned garbage, or emitted no token) — fail-closed;
* refusal (blocked, no write) when the posture is LADDERLESS without the
  operator acknowledgment;
* pass with ``--ack-no-ladder`` on ladderless/unknown postures (the
  acknowledgment names the serial/SD risk; the posture stays visible in
  the result row);
* pass when the target reports the ladder PRESENT;
* the Amlogic rootfs-window rail is NOT gated (its writer never flips a
  U-Boot env and never reboots — the ladder concept does not apply);
* the probe's device-side classification law is byte-pinned to the
  sysupgrade S9-UBOOT-LADDER block (nandboot runs auto_recovery AND the
  script carries the x0/x1 stage law) so host and device cannot drift.

All tests inject fakes — NO live miner is ever contacted.
"""

from __future__ import annotations

import argparse
import asyncio
import os
from pathlib import Path
import subprocess

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core.miner import Miner


# ----------------------------------------------------------------------
# Fakes — never contact a live miner
# ----------------------------------------------------------------------


class _FakePlan:
    def __init__(self, *, method="target_sysupgrade", outcome="supported", blockers=None):
        self.planner_outcome = outcome
        self.blockers = blockers or []
        self.method = method

    @property
    def is_blocked(self):
        return False


class _FakeResult:
    def __init__(self, *, success=True, post_verify="A/B sysupgrade verified", error="", stage1_log=""):
        self.success = success
        self.post_verify = post_verify
        self.error = error
        self.stage1_log = stage1_log


class _FakeManifest:
    def __init__(self, version="1.4.0", board_target="am2-s19jpro-zynq", model="S19j Pro"):
        self.version = version
        self.board_target = board_target
        self.model = model
        self.device_model = model


class _FakePackage:
    def __init__(self, manifest=None):
        self.manifest = manifest or _FakeManifest()

    @property
    def signature_status(self):
        return "signed"

    def validate(self):
        return []


async def _create_supported(miner, package, **kwargs):
    return _FakePlan()


async def _execute_success(miner, plan, package, password=""):
    return _FakeResult()


async def _execute_boom(miner, plan, package, password=""):  # pragma: no cover
    raise AssertionError("execute_install must NOT run when the ladder gate refuses")


def _probe_returning(posture):
    async def _probe(miner):
        return posture

    return _probe


def _run(miners, **kwargs):
    base = dict(
        package=_FakePackage(),
        password="",
        artifact_dir="/art",
        accept_am2_persistent_beta=True,
        am2_recovery_staged=True,
        accept_unsigned_package_lab_only=False,
        expected_metadata={"version": "1.4.0"},
        signature_status="signed",
        concurrency=1,
        show_progress=False,
        create_plan_fn=_create_supported,
        execute_install_fn=kwargs.pop("execute_install_fn", _execute_success),
    )
    base.update(kwargs)
    return asyncio.run(ota._run_fleet_ota(miners, **base))


# ----------------------------------------------------------------------
# Refusals — fail-closed, no write scheduled
# ----------------------------------------------------------------------


def _raising_probe():
    async def _probe(miner):
        raise RuntimeError("ssh unreachable")

    return _probe


@pytest.mark.parametrize(
    "posture",
    [ota.LADDER_POSTURE_UNKNOWN, ota.LADDER_POSTURE_LADDERLESS],
    ids=["unknown", "ladderless"],
)
def test_unknown_or_ladderless_posture_blocks_the_ab_write(posture):
    miner = Miner(ip="10.0.0.71")
    results = _run(
        [miner],
        ladder_probe_fn=_probe_returning(posture),
        execute_install_fn=_execute_boom,
    )
    data = results[0].data
    assert results[0].success is False
    assert data["ota_state"] == ota.OTA_STATE_BLOCKED
    assert data["proof_ladder_state"] == "failed"  # blocked is NOT progress
    assert data["upload_state"] == "not_attempted"
    assert data["verification_state"] == "not_attempted"
    assert data["proof_scope"] == "ladder_posture_gate_no_write"
    assert data["rollback_state"] == "not_flashed_original_slot_active"
    assert f"reported posture={posture}" in data["detail"]
    assert "--ack-no-ladder" in data["detail"]
    assert "serial/SD" in data["detail"]


def test_raising_probe_is_unknown_and_blocks():
    miner = Miner(ip="10.0.0.72")
    results = _run([miner], ladder_probe_fn=_raising_probe(), execute_install_fn=_execute_boom)
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_BLOCKED
    assert data["proof_scope"] == "ladder_posture_gate_no_write"
    assert "probe error: ssh unreachable" in data["detail"]


def test_garbage_probe_output_classifies_unknown():
    assert ota._parse_ladder_posture("DCENT_LADDER_POSTURE=banana") == ota.LADDER_POSTURE_UNKNOWN
    assert ota._parse_ladder_posture("some unrelated stdout") == ota.LADDER_POSTURE_UNKNOWN
    assert ota._parse_ladder_posture("") == ota.LADDER_POSTURE_UNKNOWN
    assert ota._parse_ladder_posture(None) == ota.LADDER_POSTURE_UNKNOWN
    assert ota._parse_ladder_posture("noise\nDCENT_LADDER_POSTURE=ladderless") == ota.LADDER_POSTURE_LADDERLESS


# ----------------------------------------------------------------------
# Pass paths
# ----------------------------------------------------------------------


def test_ladder_present_posture_passes_without_ack():
    miner = Miner(ip="10.0.0.73")
    results = _run([miner], ladder_probe_fn=_probe_returning(ota.LADDER_POSTURE_PRESENT))
    data = results[0].data
    assert results[0].success is True
    assert data["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    assert "U-Boot ladder posture=ladder_present" in data["detail"]


@pytest.mark.parametrize(
    "posture",
    [ota.LADDER_POSTURE_PRESENT, ota.LADDER_POSTURE_LADDERLESS, ota.LADDER_POSTURE_UNKNOWN],
)
def test_ack_no_ladder_passes_and_keeps_the_posture_visible(posture):
    miner = Miner(ip="10.0.0.74")
    results = _run(
        [miner],
        ladder_probe_fn=_probe_returning(posture),
        ack_no_ladder=True,
    )
    data = results[0].data
    assert results[0].success is True
    assert data["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    # The forensic fact stays on the row even under the acknowledgment.
    assert f"U-Boot ladder posture={posture}" in data["detail"]


def test_amlogic_rootfs_window_rail_is_not_gated():
    """The rootfs-window writer never flips a U-Boot env and never reboots —
    the ladder gate must not apply (and must not even probe)."""
    miner = Miner(ip="10.0.0.75")

    async def _probe(miner):  # pragma: no cover - must not be called
        raise AssertionError("ladder probe must not run on the rootfs-window rail")

    async def _create_amlogic(miner, package, **kwargs):
        return _FakePlan(method="amlogic_rootfs_window")

    results = _run(
        [miner],
        create_plan_fn=_create_amlogic,
        ladder_probe_fn=_probe,
        ack_no_ladder=False,
    )
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_WRITE_VERIFIED
    assert data["rail"] == "dcentos_fleet_rootfs_window"


def test_parser_exposes_ack_no_ladder_flag(capsys):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ota.register(sub)

    args = parser.parse_args(
        ["ota", "update-fleet", "10.0.0.76", "--package", "pkg.tar", "--ack-no-ladder"]
    )
    assert args.ack_no_ladder is True

    default = parser.parse_args(["ota", "update-fleet", "10.0.0.76", "--package", "pkg.tar"])
    assert default.ack_no_ladder is False

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["ota", "update-fleet", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "--ack-no-ladder" in help_text
    assert "serial/SD" in help_text


# ----------------------------------------------------------------------
# The device-side classification law — pinned against the sysupgrade source
# so the host probe and the on-device classifier can never drift.
# ----------------------------------------------------------------------


def test_probe_cmd_classifies_with_the_device_ladder_law():
    repo_root = Path(__file__).resolve().parents[2].parent
    sysupgrade = (
        repo_root
        / "projects"
        / "dcentos"
        / "br2_external_dcentos"
        / "board"
        / "zynq"
        / "rootfs-overlay"
        / "usr"
        / "sbin"
        / "sysupgrade"
    )
    if not sysupgrade.exists():  # pragma: no cover - repo layout pin
        pytest.skip("sysupgrade source not found in this checkout")
    text = sysupgrade.read_text(encoding="utf-8")
    # The renderer is defined before the early prewrite guard, ahead of the
    # later flip classification block. Pin its actual complete embedding.
    from dcent_toolbox.core.uboot_env import stock_ladder_probe_command, stock_ladder_shell

    assert stock_ladder_probe_command() == ota._UBOOT_LADDER_PROBE_CMD
    assert len(ota._UBOOT_LADDER_PROBE_CMD.encode("ascii")) < 2048
    assert stock_ladder_shell() in text
    assert 'recovery-posture --environment -' in ota._UBOOT_LADDER_PROBE_CMD
    # The probe refuses to classify an unreadable env (Bad CRC / default env
    # is the UNKNOWN posture), matching the device's admission law.
    assert "Bad CRC" in ota._UBOOT_LADDER_PROBE_CMD
    assert "using default environment" in ota._UBOOT_LADDER_PROBE_CMD


def _stock_ladder_cases():
    from dcent_toolbox.core import uboot_env as u
    common = {"auto_recovery": u.AUTO_RECOVERY_SCRIPT, "firmware_select": u.FIRMWARE_SELECT_SCRIPT,
              "firmware": "1", "first_boot": "yes"}
    cases = []
    for label, script in (("s9", u.S9_VENDOR_NANDBOOT_RECEIPT), ("am2", u.AM2_VENDOR_NANDBOOT_RECEIPT)):
        vendor = dict(common, bootcmd="run $modeboot", nandboot=script)
        cases.append(pytest.param(vendor, True, id=label + "-exact-stock"))
        for flag in ("sd_boot", "recovery", "factory_reset"):
            # These exact stock branches precede the ladder even when trial
            # first_boot=yes skips uenv_load. Queued OTA must refuse them.
            cases.append(pytest.param(dict(vendor, **{flag: "yes"}), False, id=label + "-active-" + flag))
    minimal = dict(common, bootcmd="run nand_boot", nand_boot=u.MINIMAL_NAND_BOOT,
                   mtdparts=u.BRAIINS_MTDPARTS, mtdids="nand0=pl35x-nand",
                   dcent_s9_first_install_recovery=u.S9_FIRST_INSTALL_RECOVERY)
    cases.extend((
        pytest.param(minimal, True, id="exact-minimal"),
        pytest.param(dict(minimal, sd_boot="yes", recovery="yes", factory_reset="yes"), True, id="minimal-dormant-flags"),
        pytest.param(dict(minimal, mtdparts="foreign"), False, id="minimal-map-drift"),
        pytest.param(dict(minimal, dcent_s9_first_install_recovery="bootm 0x3000000"), False, id="minimal-rescue-drift"),
        pytest.param(dict(minimal, auto_recovery="echo " + u.AUTO_RECOVERY_SCRIPT), False, id="helper-substring"),
        pytest.param(dict(minimal, firmware_select=u.FIRMWARE_SELECT_SCRIPT + "; true"), False, id="selector-drift"),
        pytest.param(dict(minimal, bootcmd="echo unused", nandboot=u.S9_VENDOR_NANDBOOT_RECEIPT), False, id="unreachable-nand"),
        pytest.param(dict(common, bootcmd="run nandboot", nandboot="bootm 0x3000000; run auto_recovery"), False, id="ladder-after-handoff"),
        pytest.param(dict(common, bootcmd="run nandboot", nandboot=u.TRANSITION_NANDBOOT), False, id="fixed-offset-transition"),
    ))
    return cases


@pytest.fixture
def compact_probe(tmp_path):
    # The only device command is a source-authored read-only fw_printenv
    # adapter. No MTD, installed native helper or network is consulted.
    directory = tmp_path / "bin";directory.mkdir()
    fw = directory / "fw_printenv"
    fw.write_text('#!/bin/sh\ncat "$DCENT_TEST_ENV_SNAPSHOT"\nexit "${DCENT_TEST_FW_RC:-0}"\n')
    fw.chmod(0o755)
    python = directory / "python3";python.write_text("#!/bin/sh\nexit 1\n");python.chmod(0o755)
    snapshot = tmp_path / "environment.txt"
    env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
               DCENT_TEST_ENV_SNAPSHOT=str(snapshot), DCENT_TEST_FW_RC="0")
    def run(command, text, rc=0):
        snapshot.write_text(text)
        result = subprocess.run(["/bin/sh", "-c", command], env=dict(env, DCENT_TEST_FW_RC=str(rc)),
                                text=True, capture_output=True, timeout=5)
        assert result.returncode == 0,result.stderr
        return ota._parse_ladder_posture(result.stdout)
    return run


@pytest.mark.parametrize("environment,expected", _stock_ladder_cases())
def test_compact_probe_executes_exact_stock_law_parity(compact_probe, environment, expected):
    from dcent_toolbox.core import uboot_env as u
    snapshot = "".join(key + "=" + value + "\n" for key, value in sorted(environment.items()))
    # Execute both independent production implementations: compact hash probe
    # and complete device shell classifier. Neither evaluates env values.
    shell = u.stock_ladder_shell() + '''
e=$(cat "$DCENT_TEST_ENV_SNAPSHOT")
_dcent_ladder_classify "$e"
if [ "$_LC_NAND_OK:$_LC_SCRIPT_OK" = 1:1 ]; then
 printf 'DCENT_LADDER_POSTURE=ladder_present\n'
else
 printf 'DCENT_LADDER_POSTURE=ladderless\n'
fi
'''
    posture = ota.LADDER_POSTURE_PRESENT if expected else ota.LADDER_POSTURE_LADDERLESS
    assert u.env_has_stock_ladder(environment) is expected
    assert compact_probe(ota._UBOOT_LADDER_PROBE_CMD, snapshot) == posture
    assert compact_probe(shell, snapshot) == posture


@pytest.mark.parametrize("snapshot,rc", [("firmware=1\nfirmware=2\n", 0), ("not an env\n", 0),
                                       ("Warning: Bad CRC, using default environment\n", 0), ("firmware=1\n", 1)])
def test_compact_probe_executes_unknown_on_untrusted_snapshot(compact_probe, snapshot, rc):
    assert compact_probe(ota._UBOOT_LADDER_PROBE_CMD, snapshot, rc) == ota.LADDER_POSTURE_UNKNOWN


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-v"]))
