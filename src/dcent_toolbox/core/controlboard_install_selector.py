# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Controller-first DCENT_OS installation route selection.

Antminer model names are not control-board identities.  The same S19/S21 SKU
can carry Xilinx, BeagleBone, Amlogic, Cvitek, or replacement controllers, and
those controllers do not share boot media or flash geometry.  This module
therefore consumes independently observed facts for *one* controller and maps
them onto the existing flash-readiness registry without contacting a device or
granting write authority.

The result is an operator hand-off: the exact board target, the safest current
entry command, all candidate commands, and the proof ceiling.  The selected
specialist command retains every one of its own artifact, identity,
confirmation, backup, and recovery gates.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping, Sequence

from dcent_toolbox.core.flash_readiness import (
    SDCARD_STATE_STRUCTURAL_NA,
    FlashReadinessRow,
    build_flash_readiness,
)
from dcent_toolbox.core.amlogic_offline_transaction import (
    AMLOGIC_PERSISTENT_TARGET_CONTRACTS,
)
from dcent_toolbox.core.am3_bb_merged_stock_boot_inputs import (
    S19J_PRO_NOPIC as BB_S19J_PRO_NOPIC,
    S19J_PRO_PIC as BB_S19J_PRO_PIC,
    STOCK_TOPOLOGIES as BB_STOCK_TOPOLOGIES,
)
from dcent_toolbox.core.amlogic_s19_stock_boot_inputs import (
    S19J_PRO_NOPIC as AML_S19J_PRO_NOPIC,
    S19J_PRO_PIC as AML_S19J_PRO_PIC,
    SOURCE_BY_TARGET as AML_STOCK_SOURCES,
)
from dcent_toolbox.core.install_methods import InstallMethod, MethodClass, classify
from dcent_toolbox.core.installer import iter_install_support_facts
from dcent_toolbox.core.s23_hydro_model_media import S19J_PRO_NOPIC_MODELS


SCHEMA_VERSION = 1

_FAMILY_ALIASES = {
    "am1": "am1",
    "am1xil": "am1",
    "xilam1": "am1",
    "xilinxam1": "am1",
    "zynqam1": "am1",
    "xilinxzynqam1": "am1",
    "am2": "am2",
    "am2xil": "am2",
    "xilam2": "am2",
    "xilinxam2": "am2",
    "zynqam2": "am2",
    "xilinxzynqam2": "am2",
    "am3bb": "am3-bb",
    "am335x": "am3-bb",
    "beaglebone": "am3-bb",
    "beaglebonebb": "am3-bb",
    "amlogic": "amlogic",
    "a113d": "amlogic",
    "amlogicaxg": "amlogic",
    "cv1835": "cv1835",
    "cvitekcv1835": "cv1835",
    "cvitek": "cv1835",
    "bcb100": "bcb100",
    "stm32mp157": "bcb100",
}

_TARGET_ALIASES = {
    "am2-xil-s17": "am2-s17",
    "am2-s17pro": "am2-s17p",
    "am2-s17pro-zynq": "am2-s17p",
    "am2-xil-s19": "am2-s19",
    "am2-xil-s19pro": "am2-s19pro",
    "am2-s19pro-zynq": "am2-s19pro",
    "am2-s19j": "am2-s19jpro-zynq",
    "am2-s19jpro": "am2-s19jpro-zynq",
    "am2-xil-s19jpro": "am2-s19jpro-zynq",
    "am2-t17": "am2-xil-t17",
    "am2-t19": "am2-xil-t19",
    "am2-xil-t21": "t21-xil",
    "am2-xil-s21-hydro": "s21-hydro-xil",
    "am2-s21-hydro": "s21-hydro-xil",
    "s19jpro-bb": "am3-bb-s19jpro",
    # BoardDesc/build/package ids -> readiness-layer controller ids.  Keep
    # these exact: broad am3-/amlogic prefix rewriting could route a new SKU
    # into a destructive sibling lane before that tuple is reviewed.
    "am3-s19jpro-aml": "amlogic-s19j",
    "am3-s19xp": "amlogic-s19xp",
    "am3-s19jxp": "amlogic-s19jxp",
    "am3-s19jproplus": "amlogic-s19jproplus",
    "am3-s19k": "amlogic-s19k",
    "am3-s19kpro": "amlogic-s19k",
    "am3-s21": "amlogic-s21",
    "am3-s21pro": "amlogic-s21pro",
    "am3-s21xp": "amlogic-s21xp",
    "am3-t21": "amlogic-t21",
}

_KNOWN_FAMILIES = frozenset({"am1", "am2", "am3-bb", "amlogic", "cv1835", "bcb100"})

_FINGERPRINT_BOARD_FAMILIES = {
    "bbb": "am3-bb",
    "amlogic": "amlogic",
    "cvitek": "cv1835",
    "bcb100": "bcb100",
}

_STOCK_S19J_PRO_HASHBOARD_TARGETS = {
    "am3-bb": {
        **dict.fromkeys(BB_STOCK_TOPOLOGIES[BB_S19J_PRO_PIC.target].selectors, BB_S19J_PRO_PIC.target),
        **dict.fromkeys(BB_S19J_PRO_NOPIC.nopic_variant.hashboard_ids, BB_S19J_PRO_NOPIC.target),
    },
    "amlogic": {
        AML_S19J_PRO_PIC.selector: "amlogic-s19j",
        **{profile.model_variant: profile.target for profile in S19J_PRO_NOPIC_MODELS},
    },
}


def _token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.strip().lower())


def _target_token(value: str) -> str:
    normalized = value.strip().lower()
    return _TARGET_ALIASES.get(normalized, normalized)


def _model_token(value: str) -> str:
    # Public model names use spaces, dashes, underscores or a joined vendor.
    # Strip only the exact vendor prefix after the existing punctuation fold.
    normalized = _token(value.replace("+", " plus "))
    return normalized.removeprefix("antminer")


def _unique_observation(
    raw: Mapping[str, Any],
    field: str,
    *,
    required: bool,
    normalizer=_token,
) -> tuple[str, tuple[str, ...]]:
    value = raw.get(field, [])
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        return "", (f"{field} must be a JSON list of strings",)
    cleaned = tuple(item.strip() for item in value if item.strip())
    normalized = {normalizer(item) for item in cleaned}
    normalized.discard("")
    if required and not normalized:
        return "", (f"{field} must contain one independently observed value",)
    if len(normalized) > 1:
        return "", (f"{field} contains conflicting observations: {', '.join(cleaned)}",)
    return (next(iter(normalized)) if normalized else ""), ()


def _family_from_token(value: str) -> str:
    return _FAMILY_ALIASES.get(value, "")


def _soc_family_candidates(value: str) -> frozenset[str]:
    if any(token in value for token in ("a113d", "amlogicaxg")):
        return frozenset({"amlogic"})
    if any(token in value for token in ("cv1835", "cvitek")):
        return frozenset({"cv1835"})
    if any(token in value for token in ("am335", "cortexa8")):
        return frozenset({"am3-bb"})
    if any(token in value for token in ("stm32mp157", "stm32mp15")):
        return frozenset({"bcb100"})
    if any(token in value for token in ("xc7z020", "zynq7020")):
        return frozenset({"am2"})
    if any(token in value for token in ("xc7z010", "zynq7010")):
        return frozenset({"am1"})
    if any(token in value for token in ("xc7z007", "zynq7007")):
        # 7007/7007S parts occur in both the legacy and modern Xilinx corpus.
        return frozenset({"am1", "am2"})
    return frozenset()


def _controller_family_candidates(value: str) -> frozenset[str]:
    candidates: set[str] = set()
    if any(token in value for token in ("a113d", "amlogic", "ctrlc76", "ctrlc81", "ctrlc83", "cbe")):
        candidates.add("amlogic")
    if any(token in value for token in ("cv1835", "cvitek", "ctrlc88", "ctrlcb8", "ctrlcb4")):
        candidates.add("cv1835")
    if value in {"c78", "ctrlc78", "bbbc78"} or any(
        token in value for token in ("am335", "beaglebone", "bb18", "bbctrl")
    ):
        candidates.add("am3-bb")
    if any(token in value for token in ("stm32mp", "bcb100")):
        candidates.add("bcb100")
    if value in {"c5", "ctrlc5", "c43", "ctrlc43"} or any(
        token in value
        for token in ("am1", "zynq7010", "xilinx7010", "xc7z010")
    ):
        candidates.add("am1")
    if value in {"c55", "ctrlc55", "c71", "ctrlc71"} or any(
        token in value
        for token in ("am2", "zynq7020", "xilinx7020", "xc7z020")
    ):
        candidates.add("am2")
    if any(token in value for token in ("zynq7007", "xilinx7007", "xc7z007")):
        candidates.update(("am1", "am2"))
    return frozenset(candidates)


def _model_aliases(label: str) -> frozenset[str]:
    label = re.sub(r"(?i)^antminer\s+", "", label).strip()
    aliases: set[str] = set()
    for part in re.split(r"\s+/\s+", label):
        without_note = re.sub(r"\s*\([^)]*\)\s*$", "", part).strip()
        normalized = _model_token(without_note)
        if normalized:
            aliases.add(normalized)
            if normalized.endswith("hyd"):
                aliases.add(normalized[:-3] + "hydro")
            elif normalized.endswith("hydro"):
                aliases.add(normalized[:-5] + "hyd")
    return frozenset(aliases)


def _firmware_family(value: str) -> str:
    normalized = _token(value)
    for family in ("braiinsos", "vnish", "luxos", "dcentos", "stock"):
        if family in normalized:
            return family
    return normalized


def _amlogic_pcb_code(value: str) -> str:
    normalized = _token(value)
    if "cbe" in normalized:
        return "CBE"
    for code in ("c76", "c81", "c83"):
        if code in normalized:
            return code.upper()
    return ""


def _amlogic_model_from_readiness_target(board_target: str) -> str:
    return {
        "amlogic-s19j": "s19jpro",
        "amlogic-s19xp": "s19xp",
        "amlogic-s19jxp": "s19jxp",
        "amlogic-s19jproplus": "s19jproplus",
        "amlogic-s19k": "s19kpro",
        "amlogic-s21": "s21",
        "amlogic-s21pro": "s21pro",
        "amlogic-s21xp": "s21xp",
        "amlogic-t21": "t21",
    }.get(board_target, "")


def _route_commands(row: FlashReadinessRow, source_firmware: str) -> tuple[str, ...]:
    facts = {fact.route_id: fact for fact in iter_install_support_facts()}
    install_commands: list[str] = []
    for route_id in row.toolbox_routes:
        fact = facts.get(route_id)
        if fact is None or fact.planner_outcome == "evidence-gap":
            continue
        if row.board_family == "amlogic" and fact.install_method == "runtime":
            continue
        if source_firmware and _firmware_family(
            fact.source_firmware
        ) != _firmware_family(
            source_firmware
        ):
            continue
        install_commands.append(
            f"dcent install <miner-ip> --dry-run --route {route_id} "
            "--firmware <matching-dcentos-package>"
        )
    commands: list[str] = install_commands + list(row.sdcard_commands) + list(row.source_inspection_commands)
    stock_inspection = (
        row.install_route_available is False
        and commands
        and commands[0].startswith("dcent sdcard boot-inputs inspect ")
    )
    if row.board_family == "amlogic" and not stock_inspection:
        planning = ["dcent amlogic-route --evidence <amlogic-evidence.json> --json"]
        if (_amlogic_model_from_readiness_target(row.board_target)
                and classify(row.board_target, InstallMethod.USB_OTG).klass is MethodClass.DEVELOPER_PREVIEW):
            planning.append(
                "dcent amlogic-unlock <miner-ip> --board-type amlogic --model <exact-model> --dry-run --json"
            )
        commands = planning + commands
    elif row.board_family == "cv1835" and row.board_target == "cv1835-s19jpro":
        commands.extend(
            (
                "dcent cv1835-runtime prepare --payload <dcentrald> --output <bundle-dir>",
                "dcent cv1835-runtime plan <miner-ip> --bundle <bundle-dir> --json",
            )
        )
    return tuple(dict.fromkeys(commands))


def _route_kind(row: FlashReadinessRow, commands: Sequence[str]) -> str:
    if row.board_family == "bcb100":
        return row.route_kind
    if row.board_family == "amlogic" and row.sdcard_state == SDCARD_STATE_STRUCTURAL_NA:
        return "specialist-rootfs-or-recovery-route"
    if row.board_family == "cv1835" and row.board_target == "cv1835-s19jpro":
        return "specialist-open-runtime-or-emmc-route"
    first = commands[0] if commands else ""
    if first.startswith("dcent install"):
        return "ssh-ota-or-runtime"
    if first.startswith(("dcent sdcard am1-artifact", "dcent sdcard am1-sibling-artifact")):
        return "host-artifact-only"
    if (first.startswith("dcent sdcard boot-inputs inspect")
            and row.install_route_available is False):
        return "evidence-analysis"
    if first.startswith("dcent sdcard"):
        return "external-removable-media"
    if first.startswith("dcent recovery xilinx-held"):
        return "evidence-analysis"
    if first.startswith("dcent recovery"):
        return "vendor-recovery-media"
    if first.startswith("dcent package"):
        if row.toolbox_state == "vendor-host-artifact-evidence-only":
            return "vendor-host-artifact"
        return "evidence-analysis"
    return "evidence-gap"


def _persistent_install_route_available(
    row: FlashReadinessRow, commands: Sequence[str]
) -> bool:
    """Derive OS-install availability without treating runtime as install.

    ``toolbox_routes`` also carries runtime-only and evidence-gap facts, while
    an SD command can be a host artifact builder whose own readiness row says
    there is no first-install route.  Neither is sufficient authority.  New
    readiness rows may explicitly set ``install_route_available``; otherwise
    only a selected, supported, non-runtime installer fact qualifies.
    """

    if row.install_route_available is not None:
        return row.install_route_available is True
    facts = {fact.route_id: fact for fact in iter_install_support_facts()}
    for command in commands:
        match = re.search(r"(?:^|\s)--route\s+([^\s]+)", command)
        if not match:
            continue
        fact = facts.get(match.group(1))
        if (
            fact is not None
            and fact.planner_outcome == "supported"
            and fact.install_method not in {"", "runtime"}
        ):
            return True
    return False


@dataclass(frozen=True)
class ControlBoardInstallSelection:
    status: str
    selected: bool
    board_target: str
    board_family: str
    miner_model: str
    controller: str
    soc: str
    pcb: str
    source_firmware: str
    route_kind: str
    install_route_available: bool
    recommended_command: str
    candidate_commands: tuple[str, ...]
    toolbox_routes: tuple[str, ...]
    proof_ceiling: str
    blockers: tuple[str, ...]
    required_next_observations: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    hashboard: str = ""
    stock_boot_input_target: str = ""

    def to_dict(self) -> dict[str, Any]:
        evidence_only = self.route_kind in {
            "evidence-analysis",
            "evidence-assessment",
            "evidence-gap",
            "vendor-host-artifact",
        }
        recovery_only = self.route_kind == "vendor-recovery-media"
        install_route_selected = bool(self.selected and self.install_route_available)
        runtime_route_available = bool(
            self.selected
            and not self.install_route_available
            and self.route_kind == "ssh-ota-or-runtime"
        )
        vendor_host_artifact_available = any(
            command.startswith("dcent package am3-bb-evidence")
            for command in self.candidate_commands
        )
        usb_otg_recovery_available = any(
            command.startswith("dcent amlogic-unlock ")
            for command in self.candidate_commands
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "controlboard_install_selection",
            "status": self.status,
            "selected": self.selected,
            "selection_scope": (
                "evidence_only"
                if evidence_only
                else "recovery_only"
                if recovery_only
                else "install_route_guidance"
                if install_route_selected
                else "runtime_route_guidance"
                if self.selected and self.route_kind == "ssh-ota-or-runtime"
                else "route_guidance"
            ),
            "install_route_selected": install_route_selected,
            "install_route_available": self.install_route_available,
            "runtime_route_available": runtime_route_available,
            "usb_otg_recovery_available": usb_otg_recovery_available,
            "vendor_host_artifact_available": vendor_host_artifact_available,
            "vendor_host_artifact_is_dcentos": False,
            "selector_authorizes_execution": False,
            "selector_host_file_materialization_authorized": False,
            "selector_device_contact_authorized": False,
            "selector_network_contact_authorized": False,
            "selector_block_device_write_authorized": False,
            "selector_payload_substitution_authorized": False,
            "selector_persistent_install_authorized": False,
            "device_contact": "none",
            "destructive_execution": False,
            "identity": {
                "miner_model": self.miner_model,
                "board_family": self.board_family,
                "board_target": self.board_target,
                "controller": self.controller,
                "soc": self.soc,
                "pcb": self.pcb,
                "source_firmware": self.source_firmware,
                **({"hashboard": self.hashboard} if self.hashboard else {}),
                **({"stock_boot_input_target": self.stock_boot_input_target}
                   if self.stock_boot_input_target else {}),
            },
            "route_kind": self.route_kind,
            "recommended_command": self.recommended_command,
            "candidate_commands": list(self.candidate_commands),
            "toolbox_routes": list(self.toolbox_routes),
            "proof_ceiling": self.proof_ceiling,
            "blockers": list(self.blockers),
            "required_next_observations": list(self.required_next_observations),
            "evidence_refs": list(self.evidence_refs),
        }


def _refusal(
    *,
    blockers: Sequence[str],
    required: Sequence[str] = (),
    model: str = "",
    family: str = "",
    controller: str = "",
    soc: str = "",
    pcb: str = "",
    source: str = "",
    target: str = "",
    evidence_refs: Sequence[str] = (),
) -> ControlBoardInstallSelection:
    return ControlBoardInstallSelection(
        status="refused",
        selected=False,
        board_target=target,
        board_family=family,
        miner_model=model,
        controller=controller,
        soc=soc,
        pcb=pcb,
        source_firmware=source,
        route_kind="evidence-gap",
        install_route_available=False,
        recommended_command="",
        candidate_commands=(),
        toolbox_routes=(),
        proof_ceiling="no route selected; no device contacted and no write authorized",
        blockers=tuple(blockers),
        required_next_observations=tuple(required),
        evidence_refs=tuple(evidence_refs),
    )


def _amlogic_model_assessment(
    *,
    model: str,
    controller: str,
    soc: str,
    pcb: str,
    source: str,
    target: str,
    evidence_refs: Sequence[str],
    reason: str,
) -> ControlBoardInstallSelection:
    """Hand an unregistered A113D tuple to the bounded evidence assessor."""

    command = f"dcent amlogic-route --assess-model {model} --json"
    return ControlBoardInstallSelection(
        status="assessment-only",
        selected=False,
        board_target=target,
        board_family="amlogic",
        miner_model=model,
        controller=controller,
        soc=soc,
        pcb=pcb,
        source_firmware=source,
        route_kind="evidence-assessment",
        install_route_available=False,
        recommended_command=command,
        candidate_commands=(command,),
        toolbox_routes=(),
        proof_ceiling=(
            "Exact model evidence assessment only; no PCB is inferred and no "
            "package, install, persistent update, contact, or write is authorized."
        ),
        blockers=(reason,),
        required_next_observations=(
            "Run the assessment to obtain the exact held-evidence conflicts and required observations.",
        ),
        evidence_refs=tuple(evidence_refs),
    )


def select_controlboard_install_route(
    raw: Mapping[str, Any],
) -> ControlBoardInstallSelection:
    """Select the safest existing install entry point from one observation set."""

    if not isinstance(raw, Mapping):
        return _refusal(blockers=("evidence must be one JSON object",))
    if raw.get("schema_version") != SCHEMA_VERSION:
        return _refusal(blockers=(f"schema_version must be {SCHEMA_VERSION}",))

    fields = {
        "miner_model_observations": True,
        "board_family_observations": True,
        "controller_observations": True,
        "soc_observations": True,
        "pcb_observations": False,
        "board_target_observations": False,
        "hashboard_observations": False,
        "source_firmware_observations": False,
        "storage_layout_observations": False,
        "boot_lock_epoch_observations": False,
    }
    values: dict[str, str] = {}
    errors: list[str] = []
    for field, required in fields.items():
        if field == "board_target_observations":
            normalizer = _target_token
        elif field == "miner_model_observations":
            normalizer = _model_token
        elif field == "hashboard_observations":
            normalizer = str.upper
        else:
            normalizer = _token
        value, field_errors = _unique_observation(
            raw, field, required=required, normalizer=normalizer
        )
        values[field] = value
        errors.extend(field_errors)

    refs_raw = raw.get("evidence_refs", [])
    if not isinstance(refs_raw, list) or any(not isinstance(item, str) for item in refs_raw):
        errors.append("evidence_refs must be a JSON list of strings")
        evidence_refs: tuple[str, ...] = ()
    else:
        evidence_refs = tuple(item.strip() for item in refs_raw if item.strip())

    model = values["miner_model_observations"]
    family = _family_from_token(values["board_family_observations"])
    controller = values["controller_observations"]
    soc = values["soc_observations"]
    pcb = values["pcb_observations"]
    target = values["board_target_observations"]
    source = values["source_firmware_observations"]
    hashboard = values["hashboard_observations"]

    if values["board_family_observations"] and not family:
        errors.append(
            "board_family_observations is not a recognized controller family; "
            f"expected one of {', '.join(sorted(_KNOWN_FAMILIES))}"
        )
    soc_candidates = _soc_family_candidates(soc)
    if family and soc_candidates and family not in soc_candidates:
        errors.append(
            f"observed SoC is incompatible with board family {family}: "
            f"candidates are {', '.join(sorted(soc_candidates))}"
        )
    controller_candidates = _controller_family_candidates(controller)
    if not controller_candidates:
        errors.append(
            "controller_observations is not a recognized physical controller; "
            "record an exact PCB/family/SoC label instead of an arbitrary value"
        )
    if family and controller_candidates and family not in controller_candidates:
        errors.append(
            f"observed controller is incompatible with board family {family}: "
            f"candidates are {', '.join(sorted(controller_candidates))}"
        )
    stock_s19j_pro = (
        _firmware_family(source) == "stock"
        and model in {"s19jpro", "s19jpropic", "s19jpronopic"}
        and family in _STOCK_S19J_PRO_HASHBOARD_TARGETS
    )
    exact_stock_target = ""
    if stock_s19j_pro and hashboard:
        exact_stock_target = _STOCK_S19J_PRO_HASHBOARD_TARGETS[family].get(hashboard, "")
        if soc_candidates != {family}:
            errors.append("Exact stock S19j Pro selection needs a matching observed SoC.")
        elif not exact_stock_target:
            errors.append(f"No reviewed stock {family} S19j Pro profile for hashboard {hashboard}.")
        elif target and target != exact_stock_target:
            errors.append(f"Observed hashboard {hashboard} maps to {exact_stock_target} instead of {target}.")
        elif model == "s19jpropic" and "nopic" in exact_stock_target:
            errors.append(f"Observed hashboard {hashboard} is inconsistent with the PIC model label.")
        elif model == "s19jpronopic" and "nopic" not in exact_stock_target:
            errors.append(f"Observed hashboard {hashboard} is inconsistent with the NoPIC model label.")
    if errors:
        return _refusal(
            blockers=errors,
            model=model,
            family=family,
            controller=controller,
            soc=soc,
            pcb=pcb,
            source=source,
            target=target,
            evidence_refs=evidence_refs,
        )

    target = exact_stock_target or target
    rows = tuple(row for row in build_flash_readiness() if row.board_family == family)
    if target:
        candidates = tuple(row for row in rows if row.board_target == target)
        if not candidates:
            known = ", ".join(sorted(row.board_target for row in rows)) or "none"
            if family == "amlogic" and model:
                return _amlogic_model_assessment(
                    model=model,
                    controller=controller,
                    soc=soc,
                    pcb=pcb,
                    source=source,
                    target=target,
                    evidence_refs=evidence_refs,
                    reason=(
                        f"board target {target} has no admitted readiness row; "
                        f"current registered Amlogic targets: {known}"
                    ),
                )
            return _refusal(
                blockers=(
                    f"board target {target} is not registered for observed family {family}",
                ),
                required=(f"Use an exact registered family target; current choices: {known}",),
                model=model,
                family=family,
                controller=controller,
                soc=soc,
                pcb=pcb,
                source=source,
                target=target,
                evidence_refs=evidence_refs,
            )
    else:
        candidates = tuple(row for row in rows if model in _model_aliases(row.model))

    if target and candidates and not exact_stock_target and model not in _model_aliases(candidates[0].model):
        return _refusal(
            blockers=(
                f"observed model does not match registered target {target} "
                f"({candidates[0].model})",
            ),
            required=("Re-check the miner SKU and physical controller identity independently.",),
            model=model,
            family=family,
            controller=controller,
            soc=soc,
            pcb=pcb,
            source=source,
            target=target,
            evidence_refs=evidence_refs,
        )

    if len(candidates) != 1:
        available = ", ".join(sorted(row.board_target for row in candidates or rows)) or "none"
        reason = (
            "the observed model/controller family remains ambiguous"
            if len(candidates) > 1
            else "no exact model/controller-family readiness row exists"
        )
        if family == "amlogic" and model and not candidates:
            return _amlogic_model_assessment(
                model=model,
                controller=controller,
                soc=soc,
                pcb=pcb,
                source=source,
                target=target,
                evidence_refs=evidence_refs,
                reason=f"{reason}; candidate targets: {available}",
            )
        required = (
            "Record the exact physical board target/PCB from a label, console, or trusted board file; do not infer it from the model.",
        )
        if stock_s19j_pro:
            required = (
                "Record the exact hashboard codes in hashboard_observations or use --hashboard with the saved fingerprint.",
                *required,
            )
        return _refusal(
            blockers=(f"{reason}; candidate targets: {available}",),
            required=required,
            model=model,
            family=family,
            controller=controller,
            soc=soc,
            pcb=pcb,
            source=source,
            target=target,
            evidence_refs=evidence_refs,
        )

    row = candidates[0]
    specialist_required: list[str] = []
    if family == "amlogic":
        amlogic_model_id = _amlogic_model_from_readiness_target(row.board_target)
        target_contract = AMLOGIC_PERSISTENT_TARGET_CONTRACTS.get(amlogic_model_id)
        pcb_code = _amlogic_pcb_code(pcb)
        if target_contract is not None and pcb_code:
            compatible = set(target_contract.compatible_pcbs)
            if pcb_code not in compatible:
                return _refusal(
                    blockers=(
                        f"observed PCB {pcb_code} is not compatible with {row.board_target}; "
                        f"expected one of {', '.join(sorted(compatible))}",
                    ),
                    required=(
                        "Re-check the physical Amlogic PCB identifier and select the exact matching package target.",
                    ),
                    model=model,
                    family=family,
                    controller=controller,
                    soc=soc,
                    pcb=pcb,
                    source=source,
                    target=target,
                    evidence_refs=evidence_refs,
                )
        if not values["storage_layout_observations"]:
            specialist_required.append("exact /proc/mtd rootfs-window geometry")
        if not values["boot_lock_epoch_observations"]:
            specialist_required.append("source firmware date/boot-lock epoch")
        if not source:
            specialist_required.append("source firmware family/version")
        if not values["pcb_observations"]:
            specialist_required.append("exact observed Amlogic PCB identifier")
    elif family == "cv1835" and row.board_target == "cv1835-s19jpro" and not source:
        specialist_required.append("exact already-open source firmware/version")

    commands = _route_commands(row, source)
    if exact_stock_target == "amlogic-s19j":
        stock_inputs = f"--stock-evidence controller.json --stock-bmu {AML_STOCK_SOURCES[AML_S19J_PRO_PIC.target]}"
        commands = (
            "dcent sdcard install --board-target am3-s19jpro-aml "
            "--payload <signed-classic-release-directory> --dry-run",
            f"dcent sdcard write native-sd.img.zip --device DEVICE --dry-run {stock_inputs}",
            "dcent sdcard devices --for-readback --wait-for-card 30",
            f"dcent sdcard verify-card native-sd.img.zip --device DEVICE {stock_inputs}",
        )
    elif exact_stock_target:
        commands = row.source_inspection_commands or row.sdcard_commands
    if row.board_target == "am1-s11":
        s11_controller = ""
        if any(token in controller for token in ("7010", "xc7z010")):
            s11_controller = "xilinx-7010"
        elif any(token in controller for token in ("7007", "xc7z007")):
            s11_controller = "xilinx-7007"
        if s11_controller:
            commands = (
                "dcent package am1-sibling-evidence am1-s11 "
                f"--control-board-id {s11_controller} --json",
            )
        else:
            specialist_required.append("exact S11 Xilinx 7010 or 7007 controller")
    route_kind = (
        "evidence-analysis"
        if exact_stock_target and exact_stock_target != "amlogic-s19j"
        else _route_kind(row, commands)
    )
    install_route_available = _persistent_install_route_available(row, commands)
    recommended = commands[0] if commands else ""
    proof_ceiling = (
        f"{row.verdict}; selector only. The selected specialist command must re-verify "
        "identity, artifacts, recovery, and its own execution gates."
    )
    if family == "cv1835":
        proof_ceiling += " This is not an OS install or persistent eMMC claim."
    if route_kind == "vendor-host-artifact":
        proof_ceiling += (
            " This selects an exact held vendor-image analyzer/materializer, not a "
            "DCENT payload, removable-media writer, boot witness, or install route."
        )
    blockers = list(row.blockers)
    if specialist_required:
        blockers.insert(
            0,
            "specialist planning still needs: " + "; ".join(specialist_required),
        )

    evidence_only = route_kind in {
        "evidence-analysis",
        "evidence-assessment",
        "evidence-gap",
        "vendor-host-artifact",
    }
    stock_boot_input_target = exact_stock_target
    if exact_stock_target and family == "amlogic":
        profile = AML_S19J_PRO_PIC if exact_stock_target == "amlogic-s19j" else AML_S19J_PRO_NOPIC
        stock_boot_input_target = profile.target
    return ControlBoardInstallSelection(
        status="evidence-selected" if evidence_only else "route-selected",
        selected=True,
        board_target=row.board_target,
        board_family=row.board_family,
        miner_model=row.model,
        controller=controller,
        soc=soc,
        pcb=pcb,
        source_firmware=source,
        route_kind=route_kind,
        install_route_available=install_route_available,
        recommended_command=recommended,
        candidate_commands=commands,
        toolbox_routes=row.toolbox_routes,
        proof_ceiling=proof_ceiling,
        blockers=tuple(blockers),
        required_next_observations=tuple(specialist_required),
        evidence_refs=evidence_refs,
        hashboard=hashboard,
        stock_boot_input_target=stock_boot_input_target,
    )


def observations_from_fingerprint(
    payload: Mapping[str, Any],
    *,
    board_family: str = "",
    board_target: str = "",
    source_firmware: str = "",
    hashboards: Sequence[str] = (),
) -> dict[str, Any]:
    """Translate one successful ``dcent fingerprint --json`` result.

    Xilinx fingerprinting reports the broad ``zynq`` class, which cannot
    distinguish AM1 from AM2.  It therefore requires a separately observed
    ``board_family`` override; the miner model is never used to fill that gap.
    Other families are mapped directly from the observed board type.
    """

    if not isinstance(payload, Mapping):
        raise ValueError("fingerprint JSON must be one object")
    results = payload.get("results")
    if not isinstance(results, list) or len(results) != 1:
        raise ValueError("fingerprint JSON must contain exactly one results row")
    row = results[0]
    if not isinstance(row, Mapping):
        raise ValueError("fingerprint results row must be an object")
    if row.get("success") is not True:
        raise ValueError("fingerprint row was not successful")
    if row.get("fingerprint_state") != "target_observed_identified":
        raise ValueError("fingerprint row is not target_observed_identified")
    if row.get("proof_scope") != "target_observed_identified":
        raise ValueError("fingerprint proof_scope is not target_observed_identified")

    required_strings = ("board_type", "board_variant", "soc", "miner_model")
    observed: dict[str, str] = {}
    for field in required_strings:
        value = row.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"fingerprint row is missing {field}")
        observed[field] = value.strip()

    board_type = _token(observed["board_type"])
    supplied_family = _family_from_token(_token(board_family)) if board_family else ""
    if board_family and not supplied_family:
        raise ValueError("--board-family is not a recognized exact controller family")
    if board_type == "zynq":
        if supplied_family not in {"am1", "am2"}:
            raise ValueError(
                "Zynq fingerprint is AM1/AM2-ambiguous; supply an independently "
                "observed --board-family am1 or am2"
            )
        resolved_family = supplied_family
    else:
        resolved_family = _FINGERPRINT_BOARD_FAMILIES.get(board_type, "")
        if not resolved_family:
            raise ValueError(f"unsupported fingerprint board_type: {observed['board_type']}")
        if supplied_family and supplied_family != resolved_family:
            raise ValueError(
                f"--board-family {supplied_family} conflicts with fingerprint "
                f"board_type {observed['board_type']}"
            )

    pcb = ""
    if resolved_family == "amlogic" and _token(observed["board_variant"]) in {
        "c76",
        "c81",
        "c83",
        "cbe",
    }:
        pcb = observed["board_variant"]

    ip = row.get("ip") if isinstance(row.get("ip"), str) else ""
    evidence_ref = (
        f"dcent-fingerprint:{ip}:target_observed_identified"
        if ip
        else "dcent-fingerprint:target_observed_identified"
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "miner_model_observations": [observed["miner_model"]],
        "board_family_observations": [resolved_family],
        "board_target_observations": [board_target] if board_target else [],
        "hashboard_observations": list(hashboards),
        "controller_observations": [
            f"{observed['board_type']} / {observed['board_variant']}"
        ],
        "soc_observations": [observed["soc"]],
        "pcb_observations": [pcb] if pcb else [],
        "source_firmware_observations": [source_firmware] if source_firmware else [],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": [evidence_ref],
    }


def evidence_template() -> dict[str, Any]:
    """Return a neutral one-controller observation template."""

    return {
        "schema_version": SCHEMA_VERSION,
        "_instructions": (
            "Record one physical controller. Do not infer family, PCB, SoC, or "
            "storage layout from the Antminer model. Repeated observations must agree. "
            "For stock S19j Pro, record the exact hashboard code on each observed board."
        ),
        "miner_model_observations": [],
        "board_family_observations": [],
        "board_target_observations": [],
        "hashboard_observations": [],
        "controller_observations": [],
        "soc_observations": [],
        "pcb_observations": [],
        "source_firmware_observations": [],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": [],
    }
