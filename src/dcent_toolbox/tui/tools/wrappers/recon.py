# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Recon/fingerprinting wrappers: fingerprint, probe, eeprom.

Firmware-filter rationale (wave 5b):
- ``fingerprint`` enumerates SoC + control-board family via SSH probes
  on Bitmain Antminers (BBCtrl / CVCtrl / AMLCtrl markers). BitAxe and
  WhatsMiner don't expose the same SSH surface; limit to Bitmain family.
- ``probe`` is the deep-data-extraction helper (VNish API + EEPROM +
  optional hw_diag). Same Bitmain Antminer surface.
- ``eeprom`` reads the Bitmain hash-board AT24C02D / DDR3 EEPROMs via
  I²C. Bitmain Antminers only — BitAxe / WhatsMiner / Avalon use
  different EEPROM layouts and tools.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    eeprom as cli_eeprom,
    fingerprint as cli_fingerprint,
    probe as cli_probe,
)

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    make_result,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------


_FINGERPRINT_SPEC = ToolSpec(
    name="fingerprint",
    title="Identify control board + applicable exploits",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description="Read-only board fingerprinting (SSH probes for SoC, BBCtrl/CVCtrl/AMLCtrl).",
    category="recon",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_fingerprint(*, targets: Any, args: Any, plan_only: bool, on_log: Optional[Callable[[str], None]]):
    ns = build_namespace(
        targets=list(targets),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_fingerprint.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_identified",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would fingerprint control board" if plan_only
            else f"Fingerprint completed across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# probe
# ---------------------------------------------------------------------------


_PROBE_SPEC = ToolSpec(
    name="probe",
    title="Deep data extraction (VNish API + EEPROM + diag)",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("output_dir", "path", default="probes", description="Output directory"),
        ArgSpec("deep_diag", "bool", default=False, description="Run deep hardware diagnostics"),
    ),
    description="Deep data extraction (VNish data, configs, optional hw_diag).",
    category="recon",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_probe(*, targets: Any, args: Any, plan_only: bool, on_log: Optional[Callable[[str], None]]):
    ns = build_namespace(
        targets=list(targets),
        output_dir=args.get("output_dir", "probes"),
        deep_diag=bool(args.get("deep_diag", False)),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_probe.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_vnish_data",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would deep-probe miners" if plan_only
            else f"Probe completed across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# eeprom
# ---------------------------------------------------------------------------


_EEPROM_SPEC = ToolSpec(
    name="eeprom",
    title="Read and decrypt hash board EEPROM",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("all_keys", "bool", default=False, description="Try all 4 decryption keys"),
        ArgSpec("bus", "int", description="Specific I2C bus number"),
        ArgSpec("save", "path", description="Save raw dumps to this directory"),
    ),
    description="Read-only EEPROM probe with XXTEA/XOR decode.",
    category="recon",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_eeprom(*, targets: Any, args: Any, plan_only: bool, on_log: Optional[Callable[[str], None]]):
    ns = build_namespace(
        targets=list(targets),
        all_keys=bool(args.get("all_keys", False)),
        bus=args.get("bus"),
        save=args.get("save"),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_eeprom.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_eeproms_decoded",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would read EEPROM" if plan_only
            else f"EEPROM read completed across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_FINGERPRINT_SPEC, _run_fingerprint),
    ToolEntry(_PROBE_SPEC, _run_probe),
    ToolEntry(_EEPROM_SPEC, _run_eeprom),
]
