"""On-disk DCENT_OS identity fallback (deploy-path blocker fix, 2026-05-17).

A live DCENT_OS unit whose `dcentrald` daemon is down (e.g. first-boot
crash-loop) cannot serve its identity over the :8080 API. Before this
fix the preflight classifier had no other identity source for a
DCENT_OS rootfs (it does not populate `/config/CONF_MINER_TYPE`), so
`detect_board_target()` fell to `unknown` and `dcent install` blocked
with:

    Package targets board_target=am2-s19j, but detected
    board_target=unknown

The TRUE identity is sitting on the unit's own filesystem
(`/etc/dcentos/board_target`, `/etc/dcentos/board_family`,
`/etc/dcentos-version`), written at install time and intact regardless
of daemon health. The GATHER_STATE probe now reads it (read-only) and
the classifiers use it as a FALLBACK ONLY:

  * a normal model/HWID/SoC classification (the path that resolves when
    the API is up / config is populated) still wins — purely additive;
  * the on-disk read is consulted ONLY when normal classification is
    inconclusive AND it is a genuine DCENT_OS rootfs read over an
    authenticated SSH session;
  * SSH-down / files-absent / garbage → stays `unknown` (fail-closed,
    no fabricated identity).

This is identity DETECTION only. No install safety gate, package
signature / Gate-8a check, F-1 fw_setenv mechanism, A/B logic, or
corruption-prevention guarantee is touched — those still apply to the
now-correctly-identified unit.

Models the confirmed XIL S19j Pro lab unit (`/etc/dcentos/board_target` =
`am2-s19j`, `/etc/dcentos-version` = `0.9.0`, MAC `aa:bb:cc:dd:ee:ff`).
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import create_install_plan
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import (
    detect_board_family,
    detect_board_target,
    parse_miner_state,
)


# ---------------------------------------------------------------------------
# GATHER_STATE-shaped output builders
# ---------------------------------------------------------------------------


def _gather(
    *,
    firmware_type: str = "dcentos",
    fw_ver: str = "0.9.0",
    disk_board_target: str | None = "am2-s19j",
    disk_board_family: str | None = "am2",
    disk_platform: str | None = "zynq-bm3-am2",
    disk_psu_config: str | None = "override",
    model: str = "",
    hwid: str = "",
    uio_count: int = 0,
    soc: str = "zynq",
    mac: str = "aa:bb:cc:dd:ee:ff",
) -> str:
    """Build GATHER_STATE_CMD-shaped stdout.

    A daemon-down DCENT_OS unit leaves MODEL/HWID empty (no
    /config/CONF_MINER_TYPE on a DCENT_OS rootfs) — that is precisely
    why the heuristic falls to `unknown` and the on-disk fallback must
    take over.
    """
    lines = [
        "KERNEL_VER=4.4.0-xilinx",
        "HOSTNAME=miner",
        "ARCH=armv7l",
        f"MAC={mac}",
        f"FW_TYPE={firmware_type}",
        f"FW_VER={fw_ver}",
    ]
    # The real GATHER script only emits the DCENTOS_DISK_* keys inside an
    # `if [ -f /etc/dcentos-version ]` guard. Mirror that: only a genuine
    # DCENT_OS rootfs produces them.
    if firmware_type == "dcentos":
        if disk_board_target is not None:
            lines.append(f"DCENTOS_DISK_BOARD_TARGET={disk_board_target}")
        if disk_board_family is not None:
            lines.append(f"DCENTOS_DISK_BOARD_FAMILY={disk_board_family}")
        if disk_platform is not None:
            lines.append(f"DCENTOS_DISK_PLATFORM={disk_platform}")
        if disk_psu_config is not None:
            lines.append(f"DCENTOS_DISK_PSU_CONFIG={disk_psu_config}")
    lines += [
        f"SOC={soc}",
        f"UIO_COUNT={uio_count}",
        "MTD_COUNT=5",
        "HAS_UBI=no",
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=yes",
        "HAS_UBIUPDATEVOL=yes",
        "HAS_UBIFORMAT=yes",
        "HAS_NANDDUMP=yes",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        f"HWID={hwid}",
        f"MODEL={model}",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


class _FakeSSHSession:
    user = "root"
    password = "dcentral"
    is_connected = True

    def __init__(self, output: str, exit_code: int = 0):
        self.output = output
        self.exit_code = exit_code

    async def connect(self):
        return None

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        return None

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        return self.exit_code, self.output

    def close(self):
        return None


# ---------------------------------------------------------------------------
# Parser unit tests — DCENTOS_DISK_* keys land on MinerState
# ---------------------------------------------------------------------------


def test_parser_captures_on_disk_dcentos_identity():
    state = parse_miner_state(_gather())
    assert state.firmware_type == "dcentos"
    assert state.dcentos_version == "0.9.0"
    assert state.dcentos_disk_board_target == "am2-s19j"
    assert state.dcentos_disk_board_family == "am2"
    assert state.dcentos_disk_platform == "zynq-bm3-am2"
    assert state.dcentos_disk_psu_config == "override"


# ---------------------------------------------------------------------------
# Classifier fallback — daemon-down DCENT_OS lab unit is identified, not unknown
# ---------------------------------------------------------------------------


def test_daemon_down_dcentos_unit_identified_from_disk():
    """The headline case: API down, MODEL/HWID empty, but /etc/dcentos/*
    intact → am2 / am2-s19j (NOT unknown)."""
    state = parse_miner_state(_gather())
    assert detect_board_family(state) == "am2"
    assert detect_board_target(state) == "am2-s19j"


def test_disk_family_validated_against_allowlist():
    """A garbage board_family is rejected (fail-closed)."""
    state = parse_miner_state(_gather(disk_board_family="totally-bogus"))
    # board_target still resolves from the (valid) on-disk target; family
    # falls back to the heuristic's inconclusive result rather than the
    # bogus on-disk string.
    assert detect_board_family(state) not in ("totally-bogus",)


def test_disk_target_shape_validated():
    """A shell-injection / path-traversal-shaped board_target is rejected."""
    state = parse_miner_state(
        _gather(disk_board_target="../../etc/passwd ; rm -rf /")
    )
    assert detect_board_target(state) == "unknown"


# ---------------------------------------------------------------------------
# Precedence — a normal classification still WINS (API/healthy path)
# ---------------------------------------------------------------------------


def test_normal_classification_wins_over_on_disk_fallback():
    """When MODEL/HWID classify normally (API up / config populated),
    the heuristic result is authoritative and the on-disk fallback is
    never consulted — even if the on-disk file disagrees."""
    state = parse_miner_state(
        _gather(
            disk_board_target="am2-s19j",  # would map to s19jpro-zynq
            disk_board_family="am2",
            model="Antminer S19 Pro",
            hwid="am2",
            uio_count=19,
        )
    )
    assert detect_board_family(state) == "am2"
    # Heuristic resolves S19 Pro — NOT the on-disk s19j.
    assert detect_board_target(state) == "am2-s19pro"


# ---------------------------------------------------------------------------
# Fail-closed — no fabricated identity
# ---------------------------------------------------------------------------


def test_non_dcentos_firmware_does_not_use_disk_identity():
    """A stock unit must NOT pick up any on-disk DCENT_OS identity
    (the GATHER script wouldn't emit it; defense-in-depth in the
    parser/classifier too)."""
    state = parse_miner_state(
        _gather(firmware_type="stock", fw_ver="stock", model="", hwid="")
    )
    assert detect_board_target(state) == "unknown"


def test_dcentos_but_disk_files_absent_stays_unknown():
    """Daemon down AND the /etc/dcentos/* files missing/empty → still
    fail-closed (a genuinely unidentifiable unit must NOT pass)."""
    state = parse_miner_state(
        _gather(
            disk_board_target="",
            disk_board_family="",
            disk_platform="",
            disk_psu_config="",
        )
    )
    assert state.firmware_type == "dcentos"
    assert detect_board_target(state) == "unknown"


def test_ssh_down_yields_no_state_so_unknown():
    """If SSH fails entirely, gather output is None → no MinerState is
    produced at all. Simulate the empty-output path: the parser yields a
    blank state and the classifier stays unknown (no fabrication)."""
    state = parse_miner_state("")
    assert state.firmware_type == ""
    assert detect_board_family(state) in ("unknown", "zynq-unknown")
    assert detect_board_target(state) == "unknown"


# ---------------------------------------------------------------------------
# Installer integration — the board-match blocker passes naturally
# ---------------------------------------------------------------------------


def _am2_s19j_package() -> InstallPackage:
    """Minimal package whose manifest targets am2-s19j (the XIL package
    we flashed onto lab unit)."""
    manifest = PackageManifest(
        version="0.9.0",
        package_type="sysupgrade",
        board_family="am2",
        board_target="am2-s19j",
    )
    return InstallPackage(
        rootfs=b"hsqs" + b"\x00" * 16,
        manifest=manifest,
        # has_manifest is True iff manifest_bytes is non-empty.
        manifest_bytes=b'{"board_target": "am2-s19j"}',
    )


def test_install_board_match_passes_with_on_disk_identity(monkeypatch):
    """End-to-end: a daemon-down DCENT_OS lab unit + an am2-s19j package no
    longer trips the `detected board_target=unknown` blocker, because
    the on-disk identity now resolves the unit correctly.

    This proves the fix at the exact failure site WITHOUT any safety
    override (no DCENT_ALLOW_PACKAGE_BOARD_MISMATCH, no
    --accept-degraded-hardware) — the identity is now TRUE."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_gather())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    # Ensure no env override is masking the result.
    monkeypatch.delenv("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH", raising=False)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.25"),
            package=_am2_s19j_package(),
        )
    )

    assert plan.source_firmware == "dcentos"
    assert plan.board_family == "am2"
    assert plan.board_target == "am2-s19j"

    board_mismatch_blockers = [
        b
        for b in plan.blockers
        if "detected board_target=unknown" in b
        or "detected board_family=unknown" in b
    ]
    assert board_mismatch_blockers == [], (
        "on-disk identity should make the package board-match pass "
        f"naturally; got: {plan.blockers}"
    )


def test_install_still_blocks_when_genuinely_unidentifiable(monkeypatch):
    """Counter-proof: a DCENT_OS unit whose on-disk identity files are
    ALSO gone (truly unidentifiable) must still block the mismatched
    package — the fix must not make an unidentifiable unit pass."""

    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(
            _gather(
                disk_board_target="",
                disk_board_family="",
                disk_platform="",
                disk_psu_config="",
            )
        )

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)
    monkeypatch.delenv("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH", raising=False)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.25"),
            package=_am2_s19j_package(),
        )
    )

    assert plan.board_target == "unknown"
    assert any(
        "detected board_target=unknown" in b for b in plan.blockers
    ), f"genuinely-unidentifiable unit must still block; got: {plan.blockers}"
