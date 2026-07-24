"""CV1835 is an evidence platform, not an install lane."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core import installer
from dcent_toolbox.core.cv1835_artifact_state import inspect_cv1835_artifact_state
from dcent_toolbox.core.installer import create_install_plan
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import MinerState, detect_board_family, detect_board_target
from dcent_toolbox.exploits.board_fingerprint import SOC_PATTERNS, BoardType


CV1835_TARGETS = (
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s19xp",
    "cv1835-s19i",
    "cv1835-t19",
    "cv1835-t21",
    "cv1835-s21",
)


def test_cvitek_soc_aliases_remain_detectable() -> None:
    for token in ("cvitek", "cv183", "cv181", "sophgo", "mars", "cvi-base"):
        assert SOC_PATTERNS[token] is BoardType.CVITEK


def test_cv1835_identity_is_preserved_for_policy_lookup() -> None:
    state = MinerState(
        arch="aarch64",
        soc="cv1835",
        model="Antminer S19j Pro",
        hwid="cvctrl-s19jpro",
    )
    assert detect_board_family(state) == "cv1835"
    assert detect_board_target(state) == "cv1835-s19jpro"
    assert installer._canonical_board_target("cv1835-s19jpro") == "cv1835-s19jpro"


def test_no_cv1835_install_fact_is_public() -> None:
    facts = installer.iter_install_support_facts()
    assert not [fact for fact in facts if fact.board_family == "cv1835"]
    assert not [fact for fact in facts if fact.board_target in CV1835_TARGETS]
    assert not [fact for fact in facts if fact.route_id.endswith("-emmc-lab")]


def test_removed_cv1835_cli_gate_is_not_parseable() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    install_command.register(subparsers)

    with pytest.raises(SystemExit):
        parser.parse_args(["install", "--accept-cv1835-emmc-lab", "192.0.2.30"])


class _FakeSSHSession:
    user = "root"
    password = "root"
    is_connected = True

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        return None

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        return 0, _cv1835_gather_output()

    def close(self):
        return None


def _cv1835_gather_output() -> str:
    return "\n".join(
        (
            "KERNEL_VER=4.9.38-cv1835",
            "HOSTNAME=miner",
            "ARCH=aarch64",
            "MAC=aa:bb:cc:dd:ee:ff",
            "FW_TYPE=stock",
            "FW_VER=stock",
            "SOC=cv1835",
            "UIO_COUNT=0",
            "MTD_COUNT=0",
            "HAS_UBI=no",
            "HAS_FLASH_ERASE=yes",
            "HAS_NANDWRITE=no",
            "HAS_UBIUPDATEVOL=no",
            "HAS_UBIFORMAT=no",
            "HAS_NANDDUMP=no",
            "HAS_SHA256SUM=yes",
            "TMP_FREE_KB=180000",
            "RAM_MB=512",
            "NAND_BLOCK0=ok",
            "HWID=cvctrl-s19jpro",
            "MODEL=Antminer S19j Pro",
            "GATHER_DONE",
            "",
        )
    )


@pytest.mark.parametrize("legacy_gate", [None, "1", "true"])
def test_cv1835_plan_is_unconditionally_offline_analysis_only(
    monkeypatch, legacy_gate
) -> None:
    async def ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def session(ip: str, password: str = ""):
        return _FakeSSHSession()

    if legacy_gate is None:
        monkeypatch.delenv("DCENT_CV1835_EMMC_PROVEN", raising=False)
    else:
        monkeypatch.setenv("DCENT_CV1835_EMMC_PROVEN", legacy_gate)
    monkeypatch.setattr(installer, "_check_ssh_port", ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", session)

    plan = asyncio.run(create_install_plan(Miner(ip="192.0.2.31"), package=None))

    assert plan.board_family == "cv1835"
    assert plan.board_target == "cv1835-s19jpro"
    assert plan.is_blocked
    assert "persistent-install" not in plan.available_capabilities
    assert "cv1835-emmc-proven" not in plan.available_capabilities
    assert "cv1835:offline-analysis-only" in plan.planner_evidence
    assert "cv1835:update-maturity:not-implemented" in plan.planner_evidence
    assert any("non-installable offline-analysis bundle" in item for item in plan.blockers)


def test_artifact_state_remains_read_only_diagnostic_evidence(tmp_path: Path) -> None:
    miner = Miner(ip="192.0.2.32", model="Antminer S19j Pro")
    (tmp_path / "cv1835_baseline_manifest.json").write_text(
        json.dumps(
            {
                "miner_ip": miner.ip,
                "board_target": "cv1835-s19jpro",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "cv1835_restore_manifest.json").write_text(
        json.dumps(
            {
                "miner_ip": miner.ip,
                "board_target": "cv1835-s19jpro",
                "restore_proof": {"verified": True},
                "round_trips": 3,
            }
        ),
        encoding="utf-8",
    )

    state, _guidance = inspect_cv1835_artifact_state(miner, tmp_path)

    # Diagnostic observations do not mint an install route or capability.
    assert state == "restore_verified"
    assert not [fact for fact in installer.iter_install_support_facts() if fact.board_family == "cv1835"]
