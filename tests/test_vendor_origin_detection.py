# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Lane C9 (2026-10-11) — unified vendor-origin detection registry tests.

All tests are OFFLINE and PURE: no SSH, no HTTP, no sockets. The registry
(:mod:`dcent_toolbox.core.vendor_origin`) unifies the three live probe
surfaces (detector SSH/HTTP, GATHER_STATE install preflight) behind one
declarative vocabulary; these tests pin:

* registry completeness — every ``FirmwareType`` member and every
  ``InstallSupportFact.source_firmware`` key has a signature;
* GATHER_STATE_CMD coverage matches each signature's ``gather_fw_type``
  flag exactly (an origin either emits ``FW_TYPE=<origin>`` or it does
  not — no silent drift between registry and probe);
* the ePIC UMC OS and stock Canaan markers lane C9 added to the install
  preflight parse correctly (an ePIC unit now gathers as
  ``FW_TYPE=epic_umcos`` instead of ``unknown`` — labelling only, never
  install authority);
* origin readings + reconciliation produce additive INFO/WARNING checks,
  never BLOCKERs (the fail-closed fact matcher is the authority);
* the module stays pure: no transport/network imports.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.preflight import GATHER_STATE_CMD, MinerState, Severity
from dcent_toolbox.core.vendor_origin import (
    MATRIX_ORIGINS,
    ORIGIN_SIGNATURES,
    origin_reading_from_gather_state,
    origin_reading_from_miner,
    reconcile_origin_readings,
)

# ---------------------------------------------------------------------------
# 1. Registry completeness
# ---------------------------------------------------------------------------


def test_every_firmware_type_has_a_signature() -> None:
    for member in FirmwareType:
        assert member.value in ORIGIN_SIGNATURES, (
            f"FirmwareType.{member.name} ({member.value!r}) has no "
            "ORIGIN_SIGNATURES entry — the unified origin registry must "
            "cover every detection label"
        )


def test_every_fact_source_firmware_has_a_signature() -> None:
    sources = {fact.source_firmware for fact in iter_install_support_facts(accept_risk=True)}
    for source in sources:
        assert source in ORIGIN_SIGNATURES, (
            f"install fact source_firmware {source!r} has no origin signature"
        )


def test_matrix_origins_are_signatures() -> None:
    for origin in MATRIX_ORIGINS:
        assert origin in ORIGIN_SIGNATURES


def test_signatures_carry_at_least_one_live_surface() -> None:
    """Unknown is the only origin allowed to have zero probe surfaces."""
    for origin, signature in ORIGIN_SIGNATURES.items():
        if origin == "unknown":
            continue
        assert signature.surfaces, f"origin {origin!r} declares no live detection surface"
        for surface in signature.surfaces:
            assert surface in {
                "detector-ssh",
                "detector-http",
                "detector-api",
                "gather-state",
            }, f"origin {origin!r} declares unknown surface {surface!r}"


# ---------------------------------------------------------------------------
# 2. GATHER_STATE_CMD coverage matches the registry
# ---------------------------------------------------------------------------


def _gather_emits_origin(origin: str) -> bool:
    return f'FW_TYPE={origin}' in GATHER_STATE_CMD


@pytest.mark.parametrize("origin", sorted(ORIGIN_SIGNATURES))
def test_gather_fw_type_flag_matches_probe(origin: str) -> None:
    signature = ORIGIN_SIGNATURES[origin]
    assert _gather_emits_origin(origin) == signature.gather_fw_type, (
        f"origin {origin!r}: registry says gather_fw_type={signature.gather_fw_type} "
        f"but GATHER_STATE_CMD {'does not emit' if signature.gather_fw_type else 'emits'} "
        f"FW_TYPE={origin}"
    )


def test_gather_has_epic_markers() -> None:
    """The ePIC branch mirrors detector.py: /etc/issue sentinel + bms-miner."""
    assert 'grep -q "ASIC RESISTANCE IS FUTILE" /etc/issue' in GATHER_STATE_CMD
    assert "pidof bms-miner" in GATHER_STATE_CMD


def test_gather_canaan_branch_precedes_stock_cgrep() -> None:
    """An Avalon (cgminer-based) must classify stock_canaan before stock."""
    # Match the exact echo token (stock_canaan contains "stock" as a prefix).
    canaan = GATHER_STATE_CMD.index('FW_TYPE=stock_canaan"')
    stock = GATHER_STATE_CMD.index('FW_TYPE=stock"')
    assert canaan < stock


def test_gather_epic_branch_is_read_only() -> None:
    """The ePIC branch must be grep/pidof only — no writes, no exec of vendor binaries."""
    epic_branch = GATHER_STATE_CMD.split("ASIC RESISTANCE IS FUTILE")[1][:400]
    for forbidden in ("nandwrite", "flash_erase", "fw_setenv", "i2cset", "reboot"):
        assert forbidden not in epic_branch


# ---------------------------------------------------------------------------
# 3. GATHER fixture parse: every origin label round-trips
# ---------------------------------------------------------------------------


def _gather_output(fw_type: str, soc: str = "zynq") -> str:
    return (
        "KERNEL_VER=4.6.0-xilinx\n"
        "HOSTNAME=unit\n"
        "ARCH=armv7l\n"
        f"FW_TYPE={fw_type}\n"
        "FW_VER=test\n"
        f"SOC={soc}\n"
        "MTD_COUNT=10\n"
        "GATHER_DONE\n"
    )


@pytest.mark.parametrize(
    "fw_type",
    ["stock", "braiinsos", "vnish", "luxos", "epic_umcos", "stock_canaan", "dcentos"],
)
def test_parse_miner_state_accepts_every_origin_label(fw_type: str) -> None:
    from dcent_toolbox.core.preflight import parse_miner_state

    state = parse_miner_state(_gather_output(fw_type))
    assert state.firmware_type == fw_type


def test_parse_miner_state_epic_unit() -> None:
    from dcent_toolbox.core.preflight import parse_miner_state

    state = parse_miner_state(_gather_output("epic_umcos", soc="am335x"))
    assert state.firmware_type == "epic_umcos"
    assert state.soc == "am335x"


# ---------------------------------------------------------------------------
# 4. Origin readings (pure)
# ---------------------------------------------------------------------------


def test_reading_from_gather_state_known_and_unknown() -> None:
    known = origin_reading_from_gather_state(
        MinerState(firmware_type="vnish", firmware_version="0.9.7", soc="amlogic")
    )
    assert known.origin == "vnish"
    assert known.surface == "gather-state"
    assert any("FW_TYPE=vnish" in line for line in known.evidence)

    bogus = origin_reading_from_gather_state(MinerState(firmware_type="madeup-fw"))
    assert bogus.origin == "unknown"
    empty = origin_reading_from_gather_state(MinerState())
    assert empty.origin == "unknown"


def test_reading_from_miner_uses_firmware_value() -> None:
    miner = Miner(ip="192.0.2.10", firmware=FirmwareType.EPIC_UMCOS)
    reading = origin_reading_from_miner(miner)
    assert reading.origin == "epic_umcos"
    assert reading.surface == "detector"

    miner_unknown = Miner(ip="192.0.2.11", firmware=FirmwareType.UNKNOWN)
    assert origin_reading_from_miner(miner_unknown).origin == "unknown"


def test_readings_are_pure_no_network() -> None:
    """The vendor_origin module must not import any transport/network layer."""
    import dcent_toolbox

    path = Path(dcent_toolbox.__file__).parent / "core" / "vendor_origin.py"
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    for forbidden in (
        "import socket",
        "import httpx",
        "import paramiko",
        "open_connection",
        "from dcent_toolbox.transport",
    ):
        assert forbidden not in text, f"vendor_origin.py must stay offline: found {forbidden!r}"


# ---------------------------------------------------------------------------
# 5. Reconciliation → additive preflight checks
# ---------------------------------------------------------------------------


def test_reconcile_agreement_is_info() -> None:
    gather = origin_reading_from_gather_state(
        MinerState(firmware_type="stock", soc="amlogic")
    )
    detected = origin_reading_from_miner(
        Miner(ip="192.0.2.10", firmware=FirmwareType.STOCK_BITMAIN)
    )
    checks = reconcile_origin_readings(gather, detected)
    assert len(checks) == 1
    assert checks[0].severity == Severity.INFO
    assert "stock" in checks[0].label
    # revert posture is surfaced for origins with metadata
    assert "origin is stock" in checks[0].detail


def test_reconcile_disagreement_is_warning_never_blocker() -> None:
    gather = origin_reading_from_gather_state(MinerState(firmware_type="stock"))
    detected = origin_reading_from_miner(
        Miner(ip="192.0.2.10", firmware=FirmwareType.BRAIINSOS)
    )
    checks = reconcile_origin_readings(gather, detected)
    assert len(checks) == 1
    assert checks[0].severity == Severity.WARNING
    assert "disagreement" in checks[0].label.lower()
    assert checks[0].severity != Severity.BLOCKER


def test_reconcile_both_unknown_is_warning_with_guidance() -> None:
    gather = origin_reading_from_gather_state(MinerState())
    detected = origin_reading_from_miner(Miner(ip="192.0.2.10", firmware=FirmwareType.UNKNOWN))
    checks = reconcile_origin_readings(gather, detected)
    assert len(checks) == 1
    assert checks[0].severity == Severity.WARNING
    assert "unidentified" in checks[0].label.lower()
    assert "dcent detect" in checks[0].detail


def test_reconcile_single_known_survives_other_unknown() -> None:
    gather = origin_reading_from_gather_state(
        MinerState(firmware_type="epic_umcos")
    )
    detected = origin_reading_from_miner(Miner(ip="192.0.2.10", firmware=FirmwareType.UNKNOWN))
    checks = reconcile_origin_readings(gather, detected)
    assert checks[0].severity == Severity.INFO
    assert "epic_umcos" in checks[0].label


def test_reconcile_info_names_revert_route_for_vendor_origin() -> None:
    gather = origin_reading_from_gather_state(MinerState(firmware_type="vnish"))
    detected = origin_reading_from_miner(Miner(ip="192.0.2.10", firmware=FirmwareType.VNISH))
    checks = reconcile_origin_readings(gather, detected)
    assert checks[0].severity == Severity.INFO
    assert "vnish-firmware-remove" in checks[0].detail


# ---------------------------------------------------------------------------
# 6. ePIC honesty: detection is not installability
# ---------------------------------------------------------------------------


def test_epic_origin_has_no_install_facts() -> None:
    """The brick-vector refusal: no fact carries source_firmware=epic_umcos."""
    facts = [
        fact
        for fact in iter_install_support_facts(accept_risk=True)
        if fact.source_firmware == "epic_umcos"
    ]
    assert facts == []


def test_epic_signature_documents_detect_only() -> None:
    signature = ORIGIN_SIGNATURES["epic_umcos"]
    assert "DETECT_ONLY" in signature.notes
    assert signature.gather_fw_type is True  # C9 closed the gather gap
