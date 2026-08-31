"""Tests for the board fingerprinter unlock catalog — UNLOCK-3 truth-in-advertising.

The fingerprinter (:mod:`dcent_toolbox.unlocks.board_fingerprint`) advertises a
catalog of unlock/unlock techniques per control-board class. That catalog must
NEVER imply the toolbox can perform a technique it cannot. UNLOCK-3 added an
orthogonal honesty axis — :class:`AutomationStatus` — to every advertised
technique:

* ``AUTOMATED``     — a real toolbox executor drives it end-to-end.
* ``OPERATOR_GATED``— a real toolbox executor drives it only after an
                      explicit operator gate and physical setup.
* ``PLANNER_ONLY``  — a module builds the plan/commands but stops at the LIVE
                      EXECUTION BOUNDARY (no serial port, no USB burn, no write).
* ``MANUAL``        — purely physical / out-of-band operator procedure.
* ``EVIDENCE_GAP``  — research-grade / blocked / unproven on DCENT hardware.

These tests pin the taxonomy so a future change cannot silently promote a
manual / planner-only / evidence-gap technique to "automated capability", and
so any ``AUTOMATED`` / ``OPERATOR_GATED`` / ``PLANNER_ONLY`` claim is backed by
a real, importable executor / planner module.

No network, no hardware — every assertion is against the pure ``_map_unlocks``
catalog builder.
"""

from __future__ import annotations

import importlib

import pytest

from dcent_toolbox.unlocks.board_fingerprint import (
    ApplicableUnlock,
    AutomationStatus,
    BoardFingerprint,
    BoardType,
    UnlockFeasibility,
    _identify_board,
    _map_unlocks,
    _miner_model_from_probe,
    _probe_cpu,
)

# Every board class the fingerprinter maps unlocks for.
ALL_BOARD_TYPES = [
    BoardType.ZYNQ,
    BoardType.BBB,
    BoardType.AMLOGIC,
    BoardType.CVITEK,
    BoardType.BCB100,
]


def _mapped(board_type: BoardType) -> list[ApplicableUnlock]:
    fp = BoardFingerprint(ip="10.0.0.1", board_type=board_type)
    _map_unlocks(fp)
    return fp.unlocks


def _by_name(board_type: BoardType, name: str) -> ApplicableUnlock:
    for e in _mapped(board_type):
        if e.name == name:
            return e
    raise AssertionError(f"{name!r} not in {board_type.value} catalog")


# ---------------------------------------------------------------------------
# Taxonomy shape — the four honest statuses exist and default is conservative
# ---------------------------------------------------------------------------


def test_automation_status_has_exactly_the_honest_values():
    assert {s.value for s in AutomationStatus} == {
        "automated",
        "operator_gated",
        "planner_only",
        "manual",
        "evidence_gap",
    }


def test_applicable_unlock_defaults_to_manual_not_automated():
    """An entry that forgets to declare a status must default to the LEAST
    capable honest value, never silently imply automation."""
    e = ApplicableUnlock(
        name="x", method="y", feasibility=UnlockFeasibility.EASY,
    )
    assert e.automation_status is AutomationStatus.MANUAL
    assert e.executor_ref == ""


def test_to_dict_surfaces_automation_status_and_executor_ref():
    fp = BoardFingerprint(ip="10.0.0.1", board_type=BoardType.ZYNQ)
    _map_unlocks(fp)
    rows = fp.to_dict()["unlocks"]
    assert rows, "zynq catalog must not be empty"
    for row in rows:
        assert "automation_status" in row
        assert row["automation_status"] in {s.value for s in AutomationStatus}
        assert "executor_ref" in row


# ---------------------------------------------------------------------------
# Every advertised technique carries an explicit honest status
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("board_type", ALL_BOARD_TYPES)
def test_every_unlock_has_an_automation_status(board_type):
    for e in _mapped(board_type):
        assert isinstance(e.automation_status, AutomationStatus), (
            f"{board_type.value}/{e.name} missing AutomationStatus"
        )


# ---------------------------------------------------------------------------
# AUTOMATED / OPERATOR_GATED / PLANNER_ONLY claims must name a real module
# ---------------------------------------------------------------------------

# Map a substring in executor_ref -> the importable module that must exist.
# Asserting these prevents claiming "automated" against a deleted/renamed module.
_EXECUTOR_MODULE_FOR_REF_SUBSTRING = {
    "unlocks/signature_bypass.py": "dcent_toolbox.unlocks.signature_bypass",
    "unlocks/hostname_injection.py": "dcent_toolbox.unlocks.hostname_injection",
    "unlocks/network_diag_injection.py": "dcent_toolbox.unlocks.network_diag_injection",
    "unlocks/eeprom_decrypt.py": "dcent_toolbox.unlocks.eeprom_decrypt",
    "unlocks/password_crack.py": "dcent_toolbox.unlocks.password_crack",
    "unlocks/vnish_security_audit.py": "dcent_toolbox.unlocks.vnish_security_audit",
    "unlocks/config_backup.py": "dcent_toolbox.unlocks.config_backup",
    "locked_install/uboot_console.py": "dcent_toolbox.locked_install.uboot_console",
    "locked_install/amlogic_otg_unlock.py": "dcent_toolbox.locked_install.amlogic_otg_unlock",
}


@pytest.mark.parametrize("board_type", ALL_BOARD_TYPES)
def test_automated_and_planner_entries_name_a_real_executor(board_type):
    for e in _mapped(board_type):
        if e.automation_status in (
            AutomationStatus.AUTOMATED,
            AutomationStatus.OPERATOR_GATED,
            AutomationStatus.PLANNER_ONLY,
        ):
            assert e.executor_ref, (
                f"{board_type.value}/{e.name} is {e.automation_status.value} "
                "but names no executor_ref"
            )
            matched = [
                mod
                for sub, mod in _EXECUTOR_MODULE_FOR_REF_SUBSTRING.items()
                if sub in e.executor_ref
            ]
            assert matched, (
                f"{board_type.value}/{e.name} executor_ref {e.executor_ref!r} "
                "does not reference a known module"
            )
            for mod in matched:
                importlib.import_module(mod)  # raises if the module is gone


@pytest.mark.parametrize("board_type", ALL_BOARD_TYPES)
def test_manual_and_evidence_gap_entries_make_no_executor_claim(board_type):
    """MANUAL / EVIDENCE_GAP entries must not name an executor module — naming
    one would imply automation the toolbox lacks."""
    for e in _mapped(board_type):
        if e.automation_status in (
            AutomationStatus.MANUAL,
            AutomationStatus.EVIDENCE_GAP,
        ):
            assert e.executor_ref == "", (
                f"{board_type.value}/{e.name} is {e.automation_status.value} "
                f"but claims executor_ref {e.executor_ref!r}"
            )


# ---------------------------------------------------------------------------
# Per-board honest classification (the downgrades this wave enforces)
# ---------------------------------------------------------------------------


def test_zynq_web_bypasses_are_automated():
    """The web/HTTP Zynq vectors ARE driven by `dcent unlock` executors."""
    assert _by_name(BoardType.ZYNQ, "Signature Bypass (CGI overwrite)").automation_status is (
        AutomationStatus.AUTOMATED
    )
    assert _by_name(BoardType.ZYNQ, "Hostname Injection (CVE-2018-11220)").automation_status is (
        AutomationStatus.AUTOMATED
    )
    assert _by_name(BoardType.ZYNQ, "Ping Injection (network_diag.cgi)").automation_status is (
        AutomationStatus.AUTOMATED
    )
    assert _by_name(BoardType.ZYNQ, "EEPROM Read").automation_status is (
        AutomationStatus.AUTOMATED
    )


def test_zynq_sd_card_boot_is_manual_not_automated():
    """SD card boot is physical — must NOT advertise as automated."""
    e = _by_name(BoardType.ZYNQ, "SD Card Boot")
    assert e.automation_status is AutomationStatus.MANUAL
    assert e.executor_ref == ""


def test_zynq_runme_sh_is_evidence_gap_despite_having_a_command():
    """The july2019 command exists but the technique is unproven — must be
    honest EVIDENCE_GAP, not AUTOMATED."""
    e = _by_name(BoardType.ZYNQ, "Signature Bypass (runme.sh)")
    assert e.automation_status is AutomationStatus.EVIDENCE_GAP


def test_bbb_uboot_console_is_planner_only_with_module_cross_reference():
    """U-Boot console technique has a planner that stops at the live boundary."""
    e = _by_name(BoardType.BBB, "U-Boot Serial Console")
    assert e.automation_status is AutomationStatus.PLANNER_ONLY
    assert "locked_install/uboot_console.py" in e.executor_ref
    # The cross-referenced planner module must actually exist.
    importlib.import_module("dcent_toolbox.locked_install.uboot_console")


def test_bbb_sysboot_and_sd_are_manual():
    assert _by_name(BoardType.BBB, "SYSBOOT Pin Strapping").automation_status is (
        AutomationStatus.MANUAL
    )
    assert _by_name(BoardType.BBB, "SD Card Boot").automation_status is (
        AutomationStatus.MANUAL
    )


def test_bbb_nand_write_is_evidence_gap():
    assert _by_name(BoardType.BBB, "NAND Write").automation_status is (
        AutomationStatus.EVIDENCE_GAP
    )


def test_amlogic_usb_otg_is_operator_gated_with_module_cross_reference():
    e = _by_name(BoardType.AMLOGIC, "USB OTG Unlock")
    assert e.automation_status is AutomationStatus.OPERATOR_GATED
    assert "locked_install/amlogic_otg_unlock.py" in e.executor_ref
    assert "--yes --live-burn" in e.executor_ref
    assert "does NOT drive a real USB burn" not in e.notes
    importlib.import_module("dcent_toolbox.locked_install.amlogic_otg_unlock")


def test_amlogic_physical_paths_are_manual_or_evidence_gap():
    assert _by_name(BoardType.AMLOGIC, "JP1 Jumper Recovery").automation_status is (
        AutomationStatus.MANUAL
    )
    assert _by_name(BoardType.AMLOGIC, "Board Replacement").automation_status is (
        AutomationStatus.MANUAL
    )
    assert _by_name(BoardType.AMLOGIC, "Amlogic Recovery Research").automation_status is (
        AutomationStatus.EVIDENCE_GAP
    )


def test_cvitek_is_entirely_evidence_gap_for_board_specific_routes():
    """No CV1835 unlock route is automated — all are blocked/unproven."""
    board_specific = [
        e for e in _mapped(BoardType.CVITEK)
        if e.name not in {
            "Password Recovery", "VNish Security Audit", "Config Backup/Restore",
        }
    ]
    assert board_specific, "expected CVitek board-specific entries"
    for e in board_specific:
        assert e.automation_status is AutomationStatus.EVIDENCE_GAP, (
            f"CVitek/{e.name} must be EVIDENCE_GAP, got {e.automation_status.value}"
        )


def test_bcb100_is_entirely_evidence_gap_for_board_specific_routes():
    board_specific = [
        e
        for e in _mapped(BoardType.BCB100)
        if e.name
        not in {
            "Password Recovery",
            "VNish Security Audit",
            "Config Backup/Restore",
        }
    ]
    assert board_specific
    assert all(
        entry.automation_status is AutomationStatus.EVIDENCE_GAP
        for entry in board_specific
    )


@pytest.mark.parametrize(
    ("probe", "expected"),
    [
        ("Antminer S21 Pro build 1", "S21 Pro"),
        ("Antminer-S21XP-release", "S21 XP"),
        ("Antminer S21 Hydro", "S21 Hydro"),
        ("Antminer-S21-Hyd-release", "S21 Hydro"),
        ("Antminer S21 XP Hydro", "S21 XP Hydro"),
        ("Antminer-S21XP-Hyd-release", "S21 XP Hydro"),
        ("Antminer S21e XP Hydro", "S21e XP Hydro"),
        ("U3S21EXPH FR-1.76", "S21e XP Hydro"),
        ("Antminer S21e Hydro", "S21e Hydro"),
        ("Antminer S21+ Hydro", "S21+ Hydro"),
        ("Antminer S21 XP Imm", "S21 XP Imm"),
        ("Antminer S21 XP Immersion", "S21 XP Imm"),
        ("Antminer S21 Immersion", "S21 Imm"),
        ("Antminer S21 Pro+", "S21 Pro+"),
        ("Antminer S21++", "S21++"),
        ("Antminer S21+", "S21+"),
        ("Antminer S19j XP", "S19j XP"),
        ("Antminer S19j Pro+", "S19j Pro+"),
        ("Antminer S19j Pro-A", "S19j Pro-A"),
        ("Antminer T21", "T21"),
    ],
)
def test_miner_model_probe_preserves_safety_critical_variant(probe, expected):
    assert _miner_model_from_probe(probe) == expected


@pytest.mark.asyncio
async def test_stm32mp157_probe_populates_bcb100_soc_and_variant(monkeypatch):
    async def fake_ssh_command(*args, **kwargs):
        return (
            "processor: 0\nHardware: STM32MP1\n---\narmv7l\n---\n"
            "braiins,bcb100 stm,stm32mp157\n---\nBCB100\n---\n"
            "/sys/devices/platform/stm32mp157\n---\nstm,stm32mp157"
        )

    monkeypatch.setattr(
        "dcent_toolbox.unlocks.board_fingerprint.ssh_command", fake_ssh_command
    )
    fp = BoardFingerprint(ip="192.0.2.10")

    await _probe_cpu(fp.ip, "root", "password", fp)
    _identify_board(fp)

    assert fp.board_type is BoardType.BCB100
    assert fp.soc == "STM32MP157"
    assert fp.board_variant == "BCB100"


@pytest.mark.parametrize("board_type", ALL_BOARD_TYPES)
def test_universal_tools_are_automated_on_every_board(board_type):
    """Password recovery / audit / backup run end-to-end on any firmware."""
    for name in ("Password Recovery", "VNish Security Audit", "Config Backup/Restore"):
        assert _by_name(board_type, name).automation_status is AutomationStatus.AUTOMATED


# ---------------------------------------------------------------------------
# Global invariant — no MANUAL/physical technique is ever AUTOMATED
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("board_type", ALL_BOARD_TYPES)
def test_no_physical_technique_is_marked_automated(board_type):
    """Anything whose method is physical/out-of-band must never be AUTOMATED —
    the toolbox cannot move a jumper, insert an SD card, or swap a board."""
    for e in _mapped(board_type):
        method = (e.method or "").lower()
        is_physical = method.startswith("physical")
        if is_physical:
            assert e.automation_status is not AutomationStatus.AUTOMATED, (
                f"{board_type.value}/{e.name} is physical but claims AUTOMATED"
            )
