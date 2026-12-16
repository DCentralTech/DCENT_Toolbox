# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Controller-first, no-contact DCENT_OS route selector."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Mapping

from cryptography.exceptions import UnsupportedAlgorithm
from rich.console import Console
from rich.table import Table

from dcent_toolbox.core import controlboard_install_selector
from dcent_toolbox.core.controlboard_install_selector import (
    ControlBoardInstallSelection,
    evidence_template,
    observations_from_fingerprint,
    select_controlboard_install_route,
)
from dcent_toolbox.core.flash_readiness import build_flash_readiness, stock_boot_input_preview


MAX_EVIDENCE_BYTES = 1024 * 1024
_NOPIC_MODEL_INPUTS = ("nopic_model", "model_dir", "model_public_key", "trusted_key", "expected_image_sha256")
_BB_MODEL_INPUTS = ("bb_model", "trusted_key", "expected_image_sha256")


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "controlboard-route",
        help="Choose an exact DCENT_OS route or evidence workflow from controller facts",
        description=(
            "Map one independently observed Antminer control board to the safest "
            "current SD, SSH/OTA, recovery, or specialist route. This command is "
            "offline-only: it never contacts a miner and never authorizes a write."
        ),
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--evidence",
        metavar="FILE",
        help="JSON observations for exactly one physical control board",
    )
    source.add_argument(
        "--fingerprint-json",
        metavar="FILE",
        help="Consume one successful `dcent fingerprint <ip> --json` envelope",
    )
    source.add_argument(
        "--template",
        action="store_true",
        help="Print the one-controller JSON observation template",
    )
    source.add_argument(
        "--list-targets",
        action="store_true",
        help="List current Antminer control-board routes, evidence targets, and proof ceilings",
    )
    parser.add_argument(
        "--board-family",
        help=(
            "Independent controller-family observation; mandatory for broad Zynq "
            "fingerprints because model names cannot distinguish AM1 from AM2"
        ),
    )
    parser.add_argument(
        "--board-target",
        help="Optional independently observed exact board target; never inferred",
    )
    parser.add_argument(
        "--source-firmware",
        help="Optional observed source firmware family/version for route filtering",
    )
    parser.add_argument(
        "--hashboard", action="append", metavar="CODE",
        help="Exact stock S19j Pro hashboard code with --fingerprint-json. Repeat for each observed board.",
    )
    parser.add_argument(
        "--hashboard-eeprom", action="append", metavar="FILE",
        help="Saved raw S19j Pro EEPROM page from this miner. Repeat for each observed hashboard.",
    )
    parser.add_argument(
        "--stock-bmu", metavar="FILE",
        help="Verify the stock payload selected from an original Bitmain BMU for this S19j Pro profile.",
    )
    parser.add_argument(
        "--classic-release", metavar="PATH",
        help="Verify a DCENT_OS Classic release ZIP, signed card, or release directory for the selected Amlogic BHB42601 profile.",
    )
    model = parser.add_argument_group("Joint Amlogic NoPIC development card preflight")
    model.add_argument("--nopic-model", type=Path, metavar="FILE", help="Signed .img or .img.gz to verify against --stock-bmu.")
    model.add_argument("--model-dir", type=Path, metavar="DIR", help="Signed management bundle for the development card.")
    model.add_argument("--model-public-key", type=Path, metavar="FILE", help="Trusted Ed25519 management public key.")
    bb_model = parser.add_argument_group("Joint BBCtrl S19j Pro development card preflight")
    bb_model.add_argument("--bb-model", type=Path, metavar="FILE", help="Signed BBCtrl .img or .img.gz to verify against --stock-bmu.")
    bb_model.add_argument("--profile-evidence", type=Path, metavar="FILE", help="Pinned compatibility evidence for the BBCtrl NoPIC model.")
    parser.add_argument("--trusted-key", type=Path, metavar="FILE", help="Trusted RSA FIT key for Amlogic or Ed25519 key for BBCtrl.")
    parser.add_argument("--expected-image-sha256", metavar="SHA256", help="Independently retained raw development image SHA-256.")
    parser.set_defaults(func=run)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _parse_evidence(raw: bytes) -> Mapping[str, Any]:
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError(f"evidence file exceeds {MAX_EVIDENCE_BYTES} bytes")
    try:
        value = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"evidence file is not valid unambiguous UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError("evidence JSON must be one object, not a list or scalar")
    return value


def _load_evidence(path: Path) -> Mapping[str, Any]:
    try:
        with path.open("rb") as handle:
            return _parse_evidence(handle.read(MAX_EVIDENCE_BYTES + 1))
    except OSError as exc:
        raise ValueError(f"cannot read evidence file: {exc}") from exc


def _error_payload(message: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": "controlboard_install_selection",
        "status": "refused",
        "selected": False,
        "selection_scope": "none",
        "install_route_selected": False,
        "usb_otg_recovery_available": False,
        "selector_authorizes_execution": False,
        "selector_device_contact_authorized": False,
        "selector_network_contact_authorized": False,
        "selector_block_device_write_authorized": False,
        "selector_payload_substitution_authorized": False,
        "selector_persistent_install_authorized": False,
        "device_contact": "none",
        "destructive_execution": False,
        "identity": {},
        "route_kind": "evidence-gap",
        "recommended_command": "",
        "candidate_commands": [],
        "toolbox_routes": [],
        "proof_ceiling": "no route selected",
        "blockers": [message],
        "required_next_observations": [],
        "evidence_refs": [],
    }


def _target_rows() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for row in build_flash_readiness():
        if not row.model.lower().startswith("antminer "):
            continue
        commands = controlboard_install_selector._route_commands(row, "")
        route_kind = controlboard_install_selector._route_kind(row, commands)
        install_route_available = (
            controlboard_install_selector._persistent_install_route_available(
                row, commands
            )
        )
        runtime_route_available = (
            route_kind == "ssh-ota-or-runtime" and not install_route_available
        )
        usb_otg_recovery_available = any(
            command.startswith("dcent amlogic-unlock ") for command in commands
        )
        rows.append({
            "model": row.model,
            "control_board": row.control_board,
            "board_family": row.board_family,
            "board_target": row.board_target,
            "verdict": row.verdict,
            "toolbox_state": row.toolbox_state,
            "sdcard_state": row.sdcard_state,
            "route_kind": route_kind,
            "selection_scope": (
                "evidence_only"
                if route_kind
                in {"evidence-analysis", "evidence-assessment", "evidence-gap"}
                else "recovery_only"
                if route_kind == "vendor-recovery-media"
                else "install_route_guidance"
                if install_route_available
                else "route_guidance"
            ),
            "install_route_available": install_route_available,
            "runtime_route_available": runtime_route_available,
            "usb_otg_recovery_available": usb_otg_recovery_available,
            "install_route_selected": False,
            "commands": list(commands),
            "public_install_state": row.public_install_state,
            "install_path_class": row.install_path_class,
            "proof_ceiling": row.install_path_class or row.public_install_state or row.verdict,
            "blockers": list(row.blockers),
            "required_next_observations": list(row.next_steps),
            "selector_authorizes_execution": False,
            "selector_device_contact_authorized": False,
            "selector_network_contact_authorized": False,
            "selector_block_device_write_authorized": False,
            "selector_payload_substitution_authorized": False,
            "selector_persistent_install_authorized": False,
            "device_contact": "none",
            "destructive_execution": False,
        })
    return rows


def _coverage_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize install coverage without granting any selector authority."""

    by_family: dict[str, dict[str, int]] = {}
    by_route_kind: dict[str, int] = {}
    installable: list[dict[str, str]] = []
    runtime_guidance: list[dict[str, str]] = []
    host_artifacts: list[dict[str, str]] = []
    recovery_only: list[dict[str, str]] = []
    usb_otg_recovery: list[dict[str, str]] = []
    evidence_only: list[dict[str, str]] = []

    for row in rows:
        family = str(row.get("board_family", ""))
        route_kind = str(row.get("route_kind", ""))
        scope = str(row.get("selection_scope", ""))
        family_bucket = by_family.setdefault(
            family,
            {
                "rows": 0,
                "install_route_available": 0,
                "runtime_route_guidance": 0,
                "host_artifact_only": 0,
                "vendor_recovery_only": 0,
                "usb_otg_recovery": 0,
                "evidence_only": 0,
            },
        )
        family_bucket["rows"] += 1
        by_route_kind[route_kind] = by_route_kind.get(route_kind, 0) + 1
        entry = {
            "model": str(row.get("model", "")),
            "board_target": str(row.get("board_target", "")),
            "route_kind": route_kind,
            "verdict": str(row.get("verdict", "")),
        }
        if row.get("usb_otg_recovery_available") is True:
            family_bucket["usb_otg_recovery"] += 1
            usb_otg_recovery.append(entry)
        if row.get("install_route_available") is True:
            family_bucket["install_route_available"] += 1
            installable.append(entry)
        elif row.get("runtime_route_available") is True:
            family_bucket["runtime_route_guidance"] += 1
            runtime_guidance.append(entry)
        elif route_kind in {"host-artifact-only", "vendor-host-artifact"}:
            family_bucket["host_artifact_only"] += 1
            host_artifacts.append(entry)
        elif route_kind == "vendor-recovery-media" or scope == "recovery_only":
            family_bucket["vendor_recovery_only"] += 1
            recovery_only.append(entry)
        elif scope == "evidence_only" or route_kind.startswith("evidence"):
            family_bucket["evidence_only"] += 1
            evidence_only.append(entry)

    def _sorted(items: list[dict[str, str]]) -> list[dict[str, str]]:
        return sorted(items, key=lambda item: (item["board_target"], item["model"]))

    return {
        "total_antminer_rows": len(rows),
        "install_route_available_count": len(installable),
        "runtime_route_guidance_count": len(runtime_guidance),
        "host_artifact_only_count": len(host_artifacts),
        "vendor_recovery_only_count": len(recovery_only),
        "usb_otg_recovery_count": len(usb_otg_recovery),
        "evidence_only_count": len(evidence_only),
        "by_family": dict(sorted(by_family.items())),
        "by_route_kind": dict(sorted(by_route_kind.items())),
        "install_route_targets": _sorted(installable),
        "runtime_route_targets": _sorted(runtime_guidance),
        "host_artifact_targets": _sorted(host_artifacts),
        "vendor_recovery_targets": _sorted(recovery_only),
        "usb_otg_recovery_targets": _sorted(usb_otg_recovery),
        "evidence_only_targets": _sorted(evidence_only),
        "authority": {
            "selector_authorizes_execution": False,
            "selector_device_contact_authorized": False,
            "selector_network_contact_authorized": False,
            "selector_block_device_write_authorized": False,
            "selector_persistent_install_authorized": False,
            "device_contact": "none",
        },
    }


def _csv(payload: Mapping[str, Any]) -> str:
    identity = payload.get("identity") or {}
    output = io.StringIO()
    supplemental = {
        key: json.dumps(payload[key], sort_keys=True)
        for key in ("stock_boot_input", "artifact_review", "hashboard_eeprom_evidence")
        if key in payload
    }
    writer = csv.DictWriter(
        output,
        fieldnames=(
            "status",
            "selected",
            "miner_model",
            "board_family",
            "board_target",
            "controller",
            "soc",
            "pcb",
            "route_kind",
            "recommended_command",
            "toolbox_routes",
            "blockers",
            "required_next_observations",
            *supplemental,
        ),
    )
    writer.writeheader()
    writer.writerow(
        {
            "status": payload.get("status", "refused"),
            "selected": str(bool(payload.get("selected"))).lower(),
            "miner_model": identity.get("miner_model", ""),
            "board_family": identity.get("board_family", ""),
            "board_target": identity.get("board_target", ""),
            "controller": identity.get("controller", ""),
            "soc": identity.get("soc", ""),
            "pcb": identity.get("pcb", ""),
            "route_kind": payload.get("route_kind", ""),
            "recommended_command": payload.get("recommended_command", ""),
            "toolbox_routes": ";".join(payload.get("toolbox_routes", [])),
            "blockers": ";".join(payload.get("blockers", [])),
            "required_next_observations": ";".join(
                payload.get("required_next_observations", [])
            ),
            **supplemental,
        }
    )
    return output.getvalue()


def _print_selection(payload: Mapping[str, Any]) -> None:
    console = Console()
    identity = payload.get("identity") or {}
    selected = bool(payload.get("selected"))
    color = "yellow" if selected else "red"
    console.print(
        f"[{color}]Controller route: {payload.get('status', 'refused')}[/{color}]"
    )
    console.print("  device contact: none")
    console.print("  selector authorizes execution: false")
    if identity:
        console.print(
            f"  identity: {identity.get('miner_model', '')} / "
            f"{identity.get('board_family', '')} / {identity.get('board_target', '')}"
        )
        console.print(
            f"  controller: {identity.get('controller', '')} / "
            f"{identity.get('soc', '')} / {identity.get('pcb', '') or 'PCB not supplied'}"
        )
        if hashboard := identity.get("hashboard"):
            console.print(f"  hashboard: {hashboard}", markup=False)
    if payload.get("route_kind"):
        console.print(f"  route kind: {payload.get('route_kind')}")
    if payload.get("recommended_command"):
        console.print(f"  next command: {payload.get('recommended_command')}")
    if stock := payload.get("stock_boot_input"):
        for name in stock["source_artifacts"]:
            console.print(f"  Stock file for --stock-bmu: {name}", markup=False)
    for number, page in enumerate(payload.get("hashboard_eeprom_evidence", []), 1):
        console.print(f"  EEPROM {number}: {page['board_name']} (CRC5 checked)", markup=False)
    for kind, review in payload.get("artifact_review", {}).items():
        detail = review.get("reason") or review["board_target"]
        console.print(f"  {kind.replace('_', ' ')} {review['status']}: {detail}", markup=False)
    for blocker in payload.get("blockers", []):
        console.print(f"  [yellow]proof boundary:[/yellow] {blocker}")
    for item in payload.get("required_next_observations", []):
        console.print(f"  [red]needs observation:[/red] {item}")


def _print_targets(rows: list[dict[str, Any]]) -> None:
    summary = _coverage_summary(rows)
    Console().print(
        "[bold]Coverage:[/bold] "
        f"{summary['install_route_available_count']} install routes, "
        f"{summary['runtime_route_guidance_count']} runtime routes, "
        f"{summary['vendor_recovery_only_count']} vendor recovery targets, "
        f"{summary['usb_otg_recovery_count']} USB-OTG recovery previews, "
        f"{summary['host_artifact_only_count']} host-artifact targets, "
        f"{summary['evidence_only_count']} evidence-only targets "
        f"across {summary['total_antminer_rows']} Antminer rows."
    )
    table = Table(title="Antminer controller routes and evidence targets")
    table.add_column("Model")
    table.add_column("Controller")
    table.add_column("Target")
    table.add_column("Toolbox")
    table.add_column("SD")
    table.add_column("Ceiling")
    for row in rows:
        table.add_row(
            row["model"],
            row["control_board"],
            row["board_target"],
            row["toolbox_state"],
            row["sdcard_state"],
            row["verdict"],
        )
    Console().print(table)


def _read_hashboard_eeproms(paths: list[str]) -> list[dict[str, Any]]:
    from dcent_toolbox.core.deployed_eeprom_page import PAGE_SIZE, verify_deployed_eeprom_page
    from dcent_toolbox.core.native_sd_image import read_regular_snapshot

    if len(paths) > 3:
        raise ValueError("Provide at most one EEPROM page per S19j Pro hashboard (three total).")
    pages = []
    digests = set()
    for number, supplied in enumerate(paths, 1):
        label = f"hashboard EEPROM {number}"
        try:
            raw = read_regular_snapshot(Path(supplied).expanduser(), PAGE_SIZE, label=label)
            page = verify_deployed_eeprom_page(raw)
        except (OSError, ValueError) as exc:
            raise ValueError(f"Cannot verify {label}: {exc}") from exc
        if page.board_information is None:
            raise ValueError(f"{label} needs a CRC5-checked format-4 or format-5 board identity.")
        if page.page_sha256 in digests:
            raise ValueError(f"{label} duplicates an earlier page. Use a separate dump from each observed board.")
        digests.add(page.page_sha256)
        pages.append({
            "board_name": page.board_name,
            "page_sha256": page.page_sha256,
            "format_version": page.format_version,
            "integrity_status": page.integrity_status,
            "authenticated": page.authenticated,
        })
    return pages


def _require_classic_stock_selection(selection: ControlBoardInstallSelection) -> None:
    from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import S19J_PRO_PIC

    if not selection.selected or selection.stock_boot_input_target != S19J_PRO_PIC.target:
        detail = " ".join(selection.blockers)
        raise ValueError(f"This Classic card requires the stock Amlogic BHB42601 profile. {detail}".rstrip())


def _read_stock_observations(evidence: Path) -> tuple[ControlBoardInstallSelection, str]:
    from dcent_toolbox.core.native_sd_image import read_regular_snapshot

    raw = read_regular_snapshot(evidence.expanduser(), MAX_EVIDENCE_BYTES, label="controller evidence")
    return select_controlboard_install_route(_parse_evidence(raw)), hashlib.sha256(raw).hexdigest()


def _read_verified_stock_receipt(selection: ControlBoardInstallSelection, stock_bmu: Path) -> dict[str, Any]:
    review = _review_stock_artifacts(selection, {"stock_bmu": str(stock_bmu)})["stock_bmu"]
    if review["status"] != "verified":
        raise ValueError(review["reason"])
    stock = review["report"]["receipt"]
    if stock.get("selected_inner_bmu_and_component_signatures_verified") is not True:
        raise ValueError("The selected Bitmain firmware and component signatures must verify.")
    return stock


def _stock_source_proof(selection: ControlBoardInstallSelection, digest: str, stock: dict) -> dict[str, Any]:
    return {
        "status": "verified",
        "controller_evidence_sha256": digest,
        "identity": selection.to_dict()["identity"],
        "stock_boot_input_target": selection.stock_boot_input_target,
        "stock_merge_sha256": stock["source_bmu"]["sha256"],
        "selected_inner_bmu": stock["selected_inner_bmu"],
        "component_signatures_verified": True,
        "physical_boot_verified": False,
    }


def review_classic_stock_source(evidence: Path, stock_bmu: Path) -> dict[str, Any]:
    """Join the exact saved controller observations to authenticated stock firmware."""
    selection, digest = _read_stock_observations(evidence)
    _require_classic_stock_selection(selection)
    return _stock_source_proof(selection, digest, _read_verified_stock_receipt(selection, stock_bmu))


def _require_nopic_stock_selection(selection: ControlBoardInstallSelection, profile) -> None:
    from dcent_toolbox.core.s23_hydro_model_media import S19J_PRO_NOPIC_STOCK_TARGET

    if (profile is None or not selection.selected or selection.board_family != "amlogic"
            or selection.stock_boot_input_target != S19J_PRO_NOPIC_STOCK_TARGET
            or selection.board_target != profile.target or selection.hashboard != profile.model_variant):
        detail = " ".join(selection.blockers)
        raise ValueError(
            f"NoPIC development card review requires an exact stock Amlogic NoPIC hashboard selection. {detail}".rstrip()
        )


def _nopic_stock_preflight(selection: ControlBoardInstallSelection, digest: str,
                           stock_bmu: Path, profile) -> dict[str, Any]:
    from dcent_toolbox.core.s23_hydro_model_media import verify_s19j_pro_nopic_stock_lineage

    _require_nopic_stock_selection(selection, profile)
    stock = _read_verified_stock_receipt(selection, stock_bmu)
    verify_s19j_pro_nopic_stock_lineage(profile, stock)
    return {
        **_stock_source_proof(selection, digest, stock),
        "stock_topology_sha256": stock["signed_zynq_product_lineage"]["stock_topology_sha256"],
    }


def review_nopic_stock_source(evidence: Path, stock_bmu: Path, profile) -> dict[str, Any]:
    selection, digest = _read_stock_observations(evidence)
    return _nopic_stock_preflight(selection, digest, stock_bmu, profile)


def review_amlogic_nopic_stock_model(evidence: Path, stock_bmu: Path, image: Path, fit_key: Path,
                                    expected_image_sha256: str, model_dir: Path, model_key: Path, *,
                                    output: Path | None = None) -> dict[str, Any]:
    """Select the signed Amlogic NoPIC model from the exact stock observations."""
    from dcent_toolbox.core import s23_hydro_model_media as media

    selection, digest = _read_stock_observations(evidence)
    profile = media.MANAGEMENT_MEDIA_PROFILES.get(selection.board_target)
    stock = _nopic_stock_preflight(selection, digest, stock_bmu, profile)
    report = media.verify_local_model(image, fit_key, expected_image_sha256, model_dir, model_key,
                                      output=output, model=profile)
    return {"status": "verified", "board_target": profile.target, "hashboard": selection.hashboard,
            "stock_lineage_verified": True, "stock_preflight": stock, "report": report}


def _review_stock_artifacts(
    selection: ControlBoardInstallSelection, requested: Mapping[str, str],
) -> dict[str, Any]:
    from dcent_toolbox.core import am3_bb_merged_stock_boot_inputs, amlogic_native_sd, amlogic_s19_stock_boot_inputs

    reviews = {}
    for kind, supplied in requested.items():
        try:
            if not selection.stock_boot_input_target:
                raise ValueError("Artifact review requires an exact stock S19j Pro controller, SoC and hashboard selection.")
            if kind == "classic_release":
                _require_classic_stock_selection(selection)
                target = amlogic_native_sd.TARGET
                report = amlogic_native_sd.inspect_native_card(Path(supplied).expanduser(), target)
            else:
                target = selection.stock_boot_input_target
                verifier = (amlogic_s19_stock_boot_inputs if selection.board_family == "amlogic"
                            else am3_bb_merged_stock_boot_inputs)
                report = verifier.process_stock_boot_inputs(target, Path(supplied).expanduser(), "inspect")
            reviews[kind] = {"status": "verified", "board_target": target, "report": report}
        except (OSError, RuntimeError, ValueError) as exc:
            reviews[kind] = {"status": "refused", "reason": str(exc)}
    return reviews


def _review_nopic_model(selection: ControlBoardInstallSelection, inputs: Mapping[str, Any],
                        stock_review: Mapping[str, Any]) -> dict[str, Any]:
    from dcent_toolbox.core import s23_hydro_model_media as media

    profile = next((model for model in media.S19J_PRO_NOPIC_MODELS if model.target == selection.board_target), None)
    try:
        _require_nopic_stock_selection(selection, profile)
        if stock_review["status"] != "verified":
            raise ValueError("Authenticate the original Bitmain BMU before verifying the joined development card.")
        stock = stock_review["report"].get("receipt", {})
        media.verify_s19j_pro_nopic_stock_lineage(profile, stock)
        report = media.verify_local_model(
            inputs["nopic_model"].expanduser(), inputs["trusted_key"].expanduser(), inputs["expected_image_sha256"],
            inputs["model_dir"].expanduser(), inputs["model_public_key"].expanduser(), model=profile,
        )
        return {"status": "verified", "board_target": profile.target, "stock_lineage_verified": True, "report": report}
    except (OSError, RuntimeError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError) as exc:
        return {"status": "refused", "reason": str(exc)}


def _verify_bb_model(selection: ControlBoardInstallSelection, inputs: Mapping[str, Any],
                     stock_receipt: dict | None, *, output: Path | None = None) -> dict[str, Any]:
    from dcent_toolbox.core import am3_bb_reference_model as reference
    from dcent_toolbox.core import am3_bb_volatile_model as media

    if not selection.selected or selection.board_family != "am3-bb" or not selection.hashboard:
        raise ValueError("BBCtrl development card review requires an exact stock S19j Pro hashboard selection.")
    if stock_receipt is None:
        raise ValueError("Authenticate the original Bitmain BMU before verifying the joined BBCtrl development card.")
    target = selection.stock_boot_input_target
    image = inputs["bb_model"].expanduser()
    key = inputs["trusted_key"].expanduser()
    digest = inputs["expected_image_sha256"]
    if target == reference.S19J_PRO_NOPIC_TARGET:
        if "profile_evidence" not in inputs:
            raise ValueError("--profile-evidence is required for the BBCtrl NoPIC development card")
        profile = reference.select_profile(target, selection.hashboard)
        report = reference.verify_local_model(profile, image, inputs["profile_evidence"].expanduser(),
                                              key, digest, output=output, stock_receipt=stock_receipt)
    elif target == media.S19J_PRO_PIC.target and selection.hashboard == media.S19J_PRO_PIC.hashboard:
        if "profile_evidence" in inputs:
            raise ValueError("The C78 BHB42621 model uses signed stock evidence in the original Bitmain BMU")
        report = media.verify_local_model(target, image, Path(inputs["stock_bmu"]).expanduser(),
                                          key, digest, output=output, stock_receipt=stock_receipt)
    else:
        raise ValueError("No exact BBCtrl S19j Pro model is available for these hashboard observations")
    return {"status": "verified", "board_target": target, "hashboard": selection.hashboard,
            "stock_lineage_verified": True, "report": report}


def review_c78_stock_model(evidence: Path, stock_bmu: Path, image: Path, trusted_key: Path,
                           expected_image_sha256: str, *, profile_evidence: Path | None = None,
                           output: Path | None = None) -> dict[str, Any]:
    """Verify an exact C78 model from saved stock observations and optionally publish it."""
    from dcent_toolbox.core.am3_bb_reference_model import S19J_PRO_NOPIC_TARGET
    from dcent_toolbox.core.am3_bb_volatile_model import S19J_PRO_PIC

    selection, evidence_digest = _read_stock_observations(evidence)
    if not selection.selected or selection.stock_boot_input_target not in (S19J_PRO_PIC.target, S19J_PRO_NOPIC_TARGET):
        detail = " ".join(selection.blockers)
        raise ValueError(f"Choose observations for one exact stock C78/AM335x S19j Pro. {detail}".rstrip())
    inputs = {"stock_bmu": stock_bmu, "bb_model": image, "trusted_key": trusted_key,
              "expected_image_sha256": expected_image_sha256}
    if profile_evidence is not None:
        inputs["profile_evidence"] = profile_evidence
    stock_receipt = _read_verified_stock_receipt(selection, stock_bmu.expanduser())
    result = _verify_bb_model(selection, inputs, stock_receipt, output=output)
    result["stock_preflight"] = _stock_source_proof(selection, evidence_digest, stock_receipt)
    return result


def _review_bb_model(selection: ControlBoardInstallSelection, inputs: Mapping[str, Any],
                     stock_review: Mapping[str, Any]) -> dict[str, Any]:
    try:
        receipt = stock_review["report"].get("receipt", {}) if stock_review["status"] == "verified" else None
        return _verify_bb_model(selection, inputs, receipt)
    except (OSError, RuntimeError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError) as exc:
        return {"status": "refused", "reason": str(exc)}


def _emit_selection(payload: Mapping[str, Any], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    elif output_format == "csv":
        sys.stdout.write(_csv(payload))
    else:
        _print_selection(payload)


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")
    requested = {name: value for name in ("stock_bmu", "classic_release")
                 if (value := getattr(args, name, None)) is not None}
    model_inputs = {name: value for name in dict.fromkeys((*_NOPIC_MODEL_INPUTS, *_BB_MODEL_INPUTS, "profile_evidence"))
                    if (value := getattr(args, name, None)) is not None}
    bb_review = "bb_model" in model_inputs or "profile_evidence" in model_inputs
    eeprom_paths = getattr(args, "hashboard_eeprom", None) or []
    if (requested or eeprom_paths or model_inputs) and (args.template or args.list_targets):
        payload = _error_payload("Artifact and EEPROM review need --fingerprint-json or --evidence.")
        _emit_selection(payload, output_format)
        return 2
    model_fields = _BB_MODEL_INPUTS if bb_review else _NOPIC_MODEL_INPUTS
    supplied = model_inputs.keys() - {"profile_evidence"} if bb_review else model_inputs.keys()
    if model_inputs and (supplied != set(model_fields) or "stock_bmu" not in requested):
        options = ", ".join("--" + name.replace("_", "-") for name in ("stock_bmu", *model_fields))
        label = "BBCtrl" if bb_review else "NoPIC"
        payload = _error_payload(f"Joined {label} review requires {options}.")
        _emit_selection(payload, output_format)
        return 2
    if args.template:
        print(json.dumps(evidence_template(), indent=2))
        return 0
    if args.list_targets:
        rows = _target_rows()
        if output_format == "json":
            print(
                json.dumps(
                    {
                        "schema_version": 1,
                        "kind": "controlboard_routes_and_evidence",
                        "device_contact": "none",
                        "coverage_summary": _coverage_summary(rows),
                        "rows": rows,
                    },
                    indent=2,
                )
            )
        elif output_format == "csv":
            output = io.StringIO()
            writer = csv.DictWriter(output, fieldnames=tuple(rows[0]) if rows else ())
            if rows:
                writer.writeheader()
                writer.writerows(rows)
            sys.stdout.write(output.getvalue())
        else:
            _print_targets(rows)
        return 0

    try:
        fingerprint_json = getattr(args, "fingerprint_json", None)
        if fingerprint_json:
            raw = observations_from_fingerprint(
                _load_evidence(Path(fingerprint_json).expanduser()),
                board_family=getattr(args, "board_family", None) or "",
                board_target=getattr(args, "board_target", None) or "",
                source_firmware=getattr(args, "source_firmware", None) or "",
                hashboards=getattr(args, "hashboard", None) or (),
            )
        else:
            if getattr(args, "hashboard", None):
                raise ValueError("Record hashboards in hashboard_observations when using --evidence.")
            raw = _load_evidence(Path(args.evidence).expanduser())
        pages = []
        if eeprom_paths:
            hashboards = raw.get("hashboard_observations", [])
            if not isinstance(hashboards, list) or any(not isinstance(code, str) for code in hashboards):
                raise ValueError("hashboard_observations must be a JSON list of strings.")
            pages = _read_hashboard_eeproms(eeprom_paths)
            raw = {**raw, "hashboard_observations": [*hashboards, *(page["board_name"] for page in pages)]}
        selection = select_controlboard_install_route(raw)
        if pages and selection.selected and not selection.stock_boot_input_target:
            raise ValueError("EEPROM route selection requires an exact stock S19j Pro controller and firmware observation.")
        payload = selection.to_dict()
        if stock := stock_boot_input_preview(selection.stock_boot_input_target):
            payload["stock_boot_input"] = {
                "board_target": stock["board_target"],
                "source_artifacts": stock["source_artifacts"],
                "proof_ceiling": stock["proof_ceiling"],
            }
        if pages:
            payload["hashboard_eeprom_evidence"] = pages
        if requested:
            payload["artifact_review"] = _review_stock_artifacts(selection, requested)
            if model_inputs:
                reviews = payload["artifact_review"]
                if bb_review:
                    reviews["bb_model"] = _review_bb_model(selection, {**model_inputs, "stock_bmu": requested["stock_bmu"]},
                                                           reviews["stock_bmu"])
                else:
                    reviews["nopic_model"] = _review_nopic_model(selection, model_inputs, reviews["stock_bmu"])
    except ValueError as exc:
        payload = _error_payload(str(exc))

    _emit_selection(payload, output_format)
    success = payload.get("selected") and all(
        item["status"] == "verified" for item in payload.get("artifact_review", {}).values()
    )
    return 0 if success else 2
