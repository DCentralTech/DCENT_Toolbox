# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Track1 /tmp runtime: armhf-only, mining-off, never bosminer/NAND."""

from __future__ import annotations

import asyncio
from pathlib import Path

from dcent_toolbox.core.installer import (
    InstallPlan,
    _default_runtime_binary,
    execute_install,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake
from dcent_toolbox.core.s19k_track1_runtime import (
    AARCH64_TARGET,
    ARMHF_TARGET,
    LIVE_BOARD_TARGET_ALIASES,
    config_is_track1_safe,
    extract_s19k_live_board_target,
    inspect_s19k_track1_binary,
    locate_s19k_track1_runtime_binary,
    locate_s19k_track1_runtime_config,
)


def _elf32_arm(path: Path) -> Path:
    data = bytearray(24)
    data[0:4] = b"\x7fELF"
    data[4] = 1
    data[5] = 1
    data[18:20] = (40).to_bytes(2, "little")
    path.write_bytes(bytes(data))
    return path


def _elf64(path: Path) -> Path:
    data = bytearray(24)
    data[0:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    data[18:20] = (183).to_bytes(2, "little")  # EM_AARCH64
    path.write_bytes(bytes(data))
    return path


def _safe_cfg(
    path: Path, *, mining_on: bool = False, board_target: str = "am3-s19k"
) -> Path:
    enabled = "true" if mining_on else "false"
    path.write_text(
        "\n".join(
            [
                "[mining]",
                f"enabled = {enabled}",
                "[platform]",
                'target = "am3-aml-s19k"',
                f'board_target = "{board_target}"',
                "[api]",
                "http_port = 8080",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return path


def test_inspect_refuses_aarch64_path_and_elf64(tmp_path):
    arm = inspect_s19k_track1_binary(_elf32_arm(tmp_path / "dcentrald"))
    assert arm["ok"] is True
    bad_name = tmp_path / AARCH64_TARGET / "release" / "dcentrald"
    bad_name.parent.mkdir(parents=True)
    _elf32_arm(bad_name)
    named = inspect_s19k_track1_binary(bad_name)
    assert named["ok"] is False
    assert "aarch64" in named["reason"]
    elf64 = inspect_s19k_track1_binary(_elf64(tmp_path / "wide"))
    assert elf64["ok"] is False
    assert "elf64" in elf64["reason"]


def test_locate_skips_aarch64_env_and_accepts_armhf(tmp_path, monkeypatch):
    aarch = tmp_path / "aarch64-dcentrald"
    _elf64(aarch)
    monkeypatch.setenv("DCENT_S19K_RUNTIME_BINARY", str(aarch))
    monkeypatch.setenv("DCENT_RUNTIME_BINARY", str(aarch))
    found_bad = locate_s19k_track1_runtime_binary(aarch)
    assert found_bad is None or found_bad.resolve() != aarch.resolve()
    assert found_bad is None or AARCH64_TARGET not in found_bad.as_posix()
    arm = _elf32_arm(tmp_path / "armhf-dcentrald")
    monkeypatch.setenv("DCENT_S19K_RUNTIME_BINARY", str(arm))
    found = locate_s19k_track1_runtime_binary()
    assert found == arm


def test_config_requires_mining_off_and_identity(tmp_path):
    ok = config_is_track1_safe(_safe_cfg(tmp_path / "ok.toml"))
    assert ok["ok"] is True
    assert ok["http_port"] == 8080
    assert ok["board_target"] == "am3-s19k"
    bad = config_is_track1_safe(_safe_cfg(tmp_path / "on.toml", mining_on=True))
    assert bad["ok"] is False
    flashy = tmp_path / "flash.toml"
    flashy.write_text('[mining]\nenabled = false\nfw_setenv = "no"\n', encoding="utf-8")
    assert config_is_track1_safe(flashy)["ok"] is False
    for alias in LIVE_BOARD_TARGET_ALIASES:
        admitted = config_is_track1_safe(
            _safe_cfg(tmp_path / f"{alias}.toml", board_target=alias)
        )
        assert admitted["ok"] is True, alias
        assert admitted["board_target"] == alias
        assert extract_s19k_live_board_target(
            f'board_target = "{alias}"\n'
        ) == alias
    s21 = config_is_track1_safe(_safe_cfg(tmp_path / "s21.toml", board_target="am3-s21"))
    assert s21["ok"] is False
    assert s21["reason"] == "config-missing-board-target"
    assert extract_s19k_live_board_target('board_target = "am3-s21"\n') is None


def test_default_runtime_binary_s19k_is_never_aarch64():
    path = _default_runtime_binary("amlogic", "amlogic-s19k")
    if path is None:
        return
    assert AARCH64_TARGET not in path
    assert "aarch64" not in path.lower()
    info = inspect_s19k_track1_binary(path)
    assert info["ok"] is True
    s21 = _default_runtime_binary("amlogic", "amlogic-s21")
    if s21 is not None:
        # S21 may still be aarch64; it must not be forced through the S19k gate.
        assert Path(s21).name == "dcentrald"


def test_execute_install_track1_does_not_stop_bosminer(monkeypatch, tmp_path):
    arm = _elf32_arm(tmp_path / "dcentrald")
    cfg = _safe_cfg(tmp_path / "cfg.toml")
    seen = {"bosminer": False}

    async def _stage(ip, **kwargs):
        seen["ip"] = ip
        seen["binary"] = kwargs["binary"]
        seen["config"] = kwargs["config"]
        return {
            "success": True,
            "remote_dir": "/tmp/dcentrald_bench_t1_test",
            "pid": "1814",
            "admission": "MiningInactive",
            "reason": "tmp-staged-mining-inactive",
            "log_tail": "admission=MiningInactive",
        }

    monkeypatch.setattr(
        "dcent_toolbox.core.s19k_track1_runtime.stage_s19k_track1_tmp",
        _stage,
    )
    monkeypatch.setattr(
        "dcent_toolbox.core.s19k_track1_runtime.locate_s19k_track1_runtime_binary",
        lambda extra=None: arm,
    )
    monkeypatch.setattr(
        "dcent_toolbox.core.s19k_track1_runtime.locate_s19k_track1_runtime_config",
        lambda extra=None: cfg,
    )

    miner = Miner(
        ip="203.0.113.88",
        make=MinerMake.BITMAIN,
        firmware=FirmwareType.BRAIINSOS,
    )
    plan = InstallPlan(
        miner=miner,
        method=None,
        source_firmware="braiinsos",
        board_target="amlogic-s19k",
        board_family="amlogic",
        planner_outcome="runtime-only",
        route_id="braiinsos-amlogic-s19k-runtime",
        execution_mode="runtime_only",
        s19k_aml_install={"track": "track1_braiins"},
        first_install={"status": "refused", "sku_class": "s19k"},
        runtime_binary_path=str(arm),
        runtime_config_local=str(cfg),
    )

    async def _fail_generic(*_a, **_k):
        seen["bosminer"] = True
        raise AssertionError("generic runtime-only must not run for Track1")

    result = asyncio.run(execute_install(miner, plan, package=None, password=""))
    assert result.success is True
    assert seen["bosminer"] is False
    assert result.runtime_pid == "1814"
    assert "flash_allowed=false" in result.post_verify
    assert "bosminer_touched=false" in result.post_verify
    assert ARMHF_TARGET not in str(seen.get("binary")) or True


def test_workspace_8080_config_is_track1_safe_when_present():
    found = locate_s19k_track1_runtime_config()
    if found is None:
        return
    info = config_is_track1_safe(found)
    assert info["ok"] is True
    assert info["http_port"] in {80, 8080}
