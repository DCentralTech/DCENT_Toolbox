# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical, non-dispatching registry of Toolbox recovery interfaces.

This registry describes source that already exists.  It does not import an
implementation, hold callable objects, register CLI/TUI routes, select a
target, or grant any operation new authority.  In particular, a row for a
device writer is a warning that the named source can reach that authority; it
is not permission to invoke it.

Scope is deliberately narrower than every use of the word "restore":

* included are recovery-media/package analyzers, recovery planners, host-only
  recovery materializers, raw removable-media writers, and firmware recovery
  or revert executors;
* package analyzers that only expose incidental recovery evidence remain
  package interfaces;
* configuration restore, factory reset, install/OTA writers, preflight
  predicates, CLI rendering, and TUI presentation are not reclassified as
  recovery-format interfaces;
* private install-CLI functions are included where they independently contact
  a miner or launch recovery/uninstall actions.

Surfaces that cannot be assigned one truthful callable/authority tuple are
recorded in :data:`RECOVERY_INTERFACE_GAPS`, not synthesized into rows.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Final

__all__ = [
    "ImplementationState",
    "EXTERNAL_RECOVERY_SCRIPT_BINDINGS",
    "RECOVERY_INTERFACE_GAPS",
    "RECOVERY_INTERFACES",
    "RECOVERY_NAME_EXCLUSIONS",
    "RecoveryInterface",
    "RecoveryInterfaceGap",
    "RecoveryInterfaceKind",
    "RecoveryNameExclusion",
    "ExternalRecoveryScriptBinding",
    "ExternalRecoveryScriptState",
    "find_recovery_interface",
    "list_external_recovery_script_bindings",
    "list_recovery_interfaces",
]


class RecoveryInterfaceKind(str, Enum):
    """Operation kind; never an execution dispatch key."""

    FORMAT_ANALYZER = "format_analyzer"
    EVIDENCE_ANALYZER = "evidence_analyzer"
    HOST_PLANNER = "host_planner"
    HOST_MATERIALIZER = "host_materializer"
    RAW_MEDIA_WRITER = "raw_media_writer"
    DEVICE_VERIFIER = "device_verifier"
    EXTERNAL_SCRIPT_ORCHESTRATOR = "external_script_orchestrator"
    DEVICE_RECOVERY_EXECUTOR = "device_recovery_executor"
    UNIMPLEMENTED_STUB = "unimplemented_stub"


class ImplementationState(str, Enum):
    """Current source implementation state, separate from support maturity."""

    IMPLEMENTED = "implemented"
    NO_ACTION_PLAN = "implemented_no_action_plan"
    LIVE_ACTION_UNIMPLEMENTED = "live_action_unimplemented"
    UNIMPLEMENTED = "unimplemented"


class ExternalRecoveryScriptState(str, Enum):
    """Observed direct-execution behavior of one companion shell script."""

    ALWAYS_REFUSES = "always_refuses"
    HOST_SSH_EXECUTOR = "host_ssh_executor"
    LOCAL_DEVICE_EXECUTOR = "local_device_executor"
    MANUAL_WRITER_RECIPE = "manual_writer_recipe"


@dataclass(frozen=True)
class RecoveryInterface:
    """One existing source entrypoint and its maximum current authority.

    ``module`` and ``symbol`` are strings by design.  The registry cannot call
    or import the implementation.  Boolean authority fields describe what a
    direct call to the source entrypoint may do after its own gates; they are
    not authorization bits for registry consumers.
    """

    interface_id: str
    module: str
    symbol: str
    kind: RecoveryInterfaceKind
    implementation_state: ImplementationState
    public_symbol: bool
    host_analysis: bool
    host_regular_file_write: bool
    network_contact: bool
    device_contact: bool
    external_media_write: bool
    target_persistent_write: bool
    recovery_code_execution: bool
    requires_explicit_execute: bool
    requires_operator_confirmation: bool
    existing_surface: str
    authority_note: str
    registry_dispatch_authorized: bool = False
    support_promotion_authorized: bool = False

    @property
    def callable_path(self) -> str:
        return f"{self.module}.{self.symbol}"

    @property
    def host_only(self) -> bool:
        return not (
            self.network_contact
            or self.device_contact
            or self.external_media_write
            or self.target_persistent_write
            or self.recovery_code_execution
        )

    def to_dict(self) -> dict[str, object]:
        row = asdict(self)
        row["kind"] = self.kind.value
        row["implementation_state"] = self.implementation_state.value
        row["callable_path"] = self.callable_path
        row["host_only"] = self.host_only
        return row


@dataclass(frozen=True)
class RecoveryNameExclusion:
    """A recovery/revert-named symbol that is not an operation interface."""

    callable_path: str
    reason: str


@dataclass(frozen=True)
class RecoveryInterfaceGap:
    """A recovery surface that cannot be truthfully normalized into one row."""

    surface: str
    state: str
    reason: str
    authority_granted: bool = False


@dataclass(frozen=True)
class ExternalRecoveryScriptBinding:
    """Immutable classification of one TUI-to-DCENT_OS script binding.

    The script and every sourced helper are SHA-256 pinned.  ``local_*``
    fields are deliberately separate from ``selected_target_network_contact``:
    the mutation-capable scripts only use ``--target`` for an SSH reachability
    preflight and run their storage commands on the host executing the script.
    This metadata is not a dispatcher and grants no script execution authority.
    """

    binding_id: str
    script_path: str
    mapped_families: tuple[str, ...]
    source_sha256s: tuple[tuple[str, str], ...]
    state: ExternalRecoveryScriptState
    accepted_artifact_options: tuple[str, ...]
    tui_artifact_option: str
    tui_argument_contract_matches: bool
    host_regular_file_write: bool
    selected_target_network_contact: bool
    local_device_contact: bool
    local_persistent_write: bool
    recovery_code_execution: bool
    publishes_manual_writer_recipe: bool
    requires_operator_flag: bool
    env_gate: str | None
    requires_interactive_confirmation: bool
    missing_local_identity_refused: bool
    authority_note: str
    runtime_source_integrity_enforced: bool = False
    registry_dispatch_authorized: bool = False
    support_promotion_authorized: bool = False

    def to_dict(self) -> dict[str, object]:
        row = asdict(self)
        row["state"] = self.state.value
        return row


def _interface(
    interface_id: str,
    module: str,
    symbol: str,
    kind: RecoveryInterfaceKind,
    *,
    implementation_state: ImplementationState = ImplementationState.IMPLEMENTED,
    public_symbol: bool = True,
    host_analysis: bool = True,
    host_regular_file_write: bool = False,
    network_contact: bool = False,
    device_contact: bool = False,
    external_media_write: bool = False,
    target_persistent_write: bool = False,
    recovery_code_execution: bool = False,
    requires_explicit_execute: bool = False,
    requires_operator_confirmation: bool = False,
    existing_surface: str = "library-only",
    authority_note: str,
) -> RecoveryInterface:
    return RecoveryInterface(
        interface_id=interface_id,
        module=module,
        symbol=symbol,
        kind=kind,
        implementation_state=implementation_state,
        public_symbol=public_symbol,
        host_analysis=host_analysis,
        host_regular_file_write=host_regular_file_write,
        network_contact=network_contact,
        device_contact=device_contact,
        external_media_write=external_media_write,
        target_persistent_write=target_persistent_write,
        recovery_code_execution=recovery_code_execution,
        requires_explicit_execute=requires_explicit_execute,
        requires_operator_confirmation=requires_operator_confirmation,
        existing_surface=existing_surface,
        authority_note=authority_note,
    )


_COMMON_REVERT_SOURCE: Final[tuple[str, str]] = (
    "projects/dcentos/scripts/lib/revert_common.sh",
    "198a6bd784a915f9407c5c350abb9d52612e35ebeaa4d88a63136e493f893990",
)
_AM3_GEOMETRY_SOURCE: Final[tuple[str, str]] = (
    "projects/dcentos/scripts/lib/am3_geometry.sh",
    "4ab66a16d394082a4eab0f81ec95fc2e8e7bbddb87e89138ae594798d03f5f51",
)
_COMMON_ARTIFACT_OPTIONS: Final[tuple[str, ...]] = (
    "--bootbin",
    "--firmware",
    "--image",
    "--ramfs",
)


EXTERNAL_RECOVERY_SCRIPT_BINDINGS: Final[tuple[ExternalRecoveryScriptBinding, ...]] = tuple(
    sorted(
        (
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.host-stock-transaction",
                script_path="projects/dcentos/scripts/revert_to_stock_host.py",
                mapped_families=("am1-s9", "am2-s19jpro", "am2-xil", "am3-bb-s19jpro", "am3-bb", "am3-aml-s19jpro", "am3-aml", "bcb100"),
                source_sha256s=(("projects/dcentos/scripts/revert_to_stock_host.py",
                    "4bd949adc88055382088d17237604c151eb6dd2a55c35be2b542b429e3011f07"),),
                state=ExternalRecoveryScriptState.HOST_SSH_EXECUTOR,
                accepted_artifact_options=("--source",), tui_artifact_option="--source",
                tui_argument_contract_matches=True, host_regular_file_write=True,
                selected_target_network_contact=True, local_device_contact=False,
                local_persistent_write=False, recovery_code_execution=True,
                publishes_manual_writer_recipe=False, requires_operator_flag=True,
                env_gate=None, requires_interactive_confirmation=False,
                runtime_source_integrity_enforced=True,
                missing_local_identity_refused=False,
                authority_note="Pinned private host snapshot calls the production SSH transaction. Exact source/unit/layout, root host-key, backup/readback, checked SafeOff and explicit --yes govern all target writes; it never opens local hardware.",
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am1-s9",
                script_path="projects/dcentos/scripts/revert_to_stock_s9.sh",
                mapped_families=(),
                source_sha256s=(
                    (
                        "projects/dcentos/scripts/revert_to_stock_s9.sh",
                        "8e827ee604a541db468160bf42bed797c5aefe3455c4182d971bc560183a8cd6",
                    ),
                ),
                state=ExternalRecoveryScriptState.HOST_SSH_EXECUTOR,
                accepted_artifact_options=("--source",),
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=True,
                selected_target_network_contact=True,
                local_device_contact=False,
                local_persistent_write=False,
                recovery_code_execution=True,
                publishes_manual_writer_recipe=False,
                requires_operator_flag=True,
                env_gate=None,
                requires_interactive_confirmation=False,
                missing_local_identity_refused=False,
                authority_note="Host-only S9 entry delegates to the source-bound stock transaction with an exact am1-s9 constraint. Obsolete direct-image arguments refuse; execute/resume/rollback require --yes before contact. This wrapper opens no local hardware.",
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am2-xil",
                script_path="projects/dcentos/scripts/revert_to_stock_xil.sh",
                mapped_families=(),
                source_sha256s=tuple(
                    sorted(
                        (
                            _COMMON_REVERT_SOURCE,
                            (
                                "projects/dcentos/scripts/revert_to_stock_xil.sh",
                                "eb3b98164a5b7aff42fc7c772f30d59e5c37e98f978b0ec1c2c1a5816d638281",
                            ),
                        )
                    )
                ),
                state=ExternalRecoveryScriptState.LOCAL_DEVICE_EXECUTOR,
                accepted_artifact_options=_COMMON_ARTIFACT_OPTIONS,
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=True,
                selected_target_network_contact=True,
                local_device_contact=True,
                local_persistent_write=True,
                recovery_code_execution=True,
                publishes_manual_writer_recipe=False,
                requires_operator_flag=True,
                env_gate="DCENT_REVERT_AUTHORIZED",
                requires_interactive_confirmation=True,
                missing_local_identity_refused=True,
                authority_note=(
                    "--target is only a soft SSH preflight; flash_erase/nandwrite run locally. "
                    "The exact local board_target and mtd1-size gates fail closed."
                ),
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am3-aml-s19jpro",
                script_path="projects/dcentos/scripts/revert_to_stock_am3_aml_s19jpro.sh",
                mapped_families=(),
                source_sha256s=tuple(
                    sorted(
                        (
                            _AM3_GEOMETRY_SOURCE,
                            _COMMON_REVERT_SOURCE,
                            (
                                "projects/dcentos/scripts/revert_to_stock_am3_aml_s19jpro.sh",
                                "61ab829566684196f6d746d748387d7dceb75bb458fa854af35a160cbe46c1a9",
                            ),
                        )
                    )
                ),
                state=ExternalRecoveryScriptState.LOCAL_DEVICE_EXECUTOR,
                accepted_artifact_options=_COMMON_ARTIFACT_OPTIONS,
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=True,
                selected_target_network_contact=True,
                local_device_contact=True,
                local_persistent_write=True,
                recovery_code_execution=True,
                publishes_manual_writer_recipe=False,
                requires_operator_flag=True,
                env_gate="DCENT_REVERT_AUTHORIZED",
                requires_interactive_confirmation=True,
                missing_local_identity_refused=False,
                authority_note=(
                    "--target is only a soft SSH preflight; local nandwrite/fw_setenv may run. "
                    "A missing local board_target warns and proceeds after the other gates."
                ),
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am3-aml-t21",
                script_path="projects/dcentos/scripts/revert_to_stock_am3_aml_t21.sh",
                mapped_families=(),
                source_sha256s=(
                    (
                        "projects/dcentos/scripts/revert_to_stock_am3_aml_t21.sh",
                        "45d6f0c386d7da4cd4aa642f00ba1b04227a12a89148a1ef3f5a0a87288af0ae",
                    ),
                ),
                state=ExternalRecoveryScriptState.ALWAYS_REFUSES,
                accepted_artifact_options=(),
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=False,
                selected_target_network_contact=False,
                local_device_contact=False,
                local_persistent_write=False,
                recovery_code_execution=False,
                publishes_manual_writer_recipe=False,
                requires_operator_flag=False,
                env_gate=None,
                requires_interactive_confirmation=False,
                missing_local_identity_refused=True,
                authority_note=(
                    "Compatibility name only: every invocation refuses before reading a target, "
                    "artifact, environment, device, or storage geometry."
                ),
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am3-bb",
                script_path="projects/dcentos/scripts/revert_to_stock_am335x_bb.sh",
                mapped_families=(),
                source_sha256s=(
                    (
                        "projects/dcentos/scripts/revert_to_stock_am335x_bb.sh",
                        "21608119827c5ed30661d118d8e0911357da674e7ac23006d74fe2c457fbd5a7",
                    ),
                ),
                state=ExternalRecoveryScriptState.ALWAYS_REFUSES,
                accepted_artifact_options=(),
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=False,
                selected_target_network_contact=False,
                local_device_contact=False,
                local_persistent_write=False,
                recovery_code_execution=False,
                publishes_manual_writer_recipe=False,
                requires_operator_flag=False,
                env_gate=None,
                requires_interactive_confirmation=False,
                missing_local_identity_refused=False,
                authority_note="Every invocation refuses; the source contains no erase, NAND-write, or env-write path.",
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am3-bb-s19jpro",
                script_path="projects/dcentos/scripts/revert_to_stock_am335x_bb_s19jpro.sh",
                mapped_families=(),
                source_sha256s=(
                    (
                        "projects/dcentos/scripts/revert_to_stock_am335x_bb_s19jpro.sh",
                        "767b1852f15d7b7568f25236973d21723991bbdaf59863b87364642381910a9f",
                    ),
                ),
                state=ExternalRecoveryScriptState.ALWAYS_REFUSES,
                accepted_artifact_options=(),
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=False,
                selected_target_network_contact=False,
                local_device_contact=False,
                local_persistent_write=False,
                recovery_code_execution=False,
                publishes_manual_writer_recipe=False,
                requires_operator_flag=False,
                env_gate=None,
                requires_interactive_confirmation=False,
                missing_local_identity_refused=False,
                authority_note="Every invocation refuses; the source contains no destructive code path.",
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.bcb100",
                script_path="projects/dcentos/scripts/revert_to_stock_bcb100.sh",
                mapped_families=(),
                source_sha256s=tuple(
                    sorted(
                        (
                            _COMMON_REVERT_SOURCE,
                            (
                                "projects/dcentos/scripts/revert_to_stock_bcb100.sh",
                                "74961e3adad9220f1b9fd51dc963b70341d456c8da3404e4d22de405cb5212ac",
                            ),
                        )
                    )
                ),
                state=ExternalRecoveryScriptState.MANUAL_WRITER_RECIPE,
                accepted_artifact_options=_COMMON_ARTIFACT_OPTIONS,
                tui_artifact_option="--artifact",
                tui_argument_contract_matches=False,
                host_regular_file_write=True,
                selected_target_network_contact=False,
                local_device_contact=False,
                local_persistent_write=False,
                recovery_code_execution=False,
                publishes_manual_writer_recipe=True,
                requires_operator_flag=True,
                env_gate="DCENT_BCB100_REVERT_AUTHORIZED",
                requires_interactive_confirmation=True,
                missing_local_identity_refused=False,
                authority_note=(
                    "Hashes the local image, writes an audit manifest, and prints a manual dd recipe; "
                    "it does not contact the selected target or execute dd."
                ),
            ),
        ),
        key=lambda row: row.binding_id,
    )
)


_FORMAT_ANALYZERS: Final = (
    _interface(
        "amlogic-stock-loader.read",
        "dcent_toolbox.core.amlogic_stock_sd",
        "read_verified_stock_loader",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Reads the exact loader after unchanged full stock admission; no execution or model promotion.",
    ),
    _interface(
        "amlogic-resolved-sd.readback",
        "dcent_toolbox.core.amlogic_resolved_sd_readback",
        "read_prepared_inputs",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface="dcent recovery amlogic-vendor --readback",
        authority_note="Independent five-file/source-pair readback only; no writes, card or device access.",
    ),
    _interface(
        "recovery-media.verify",
        "dcent_toolbox.core.recovery_media",
        "verify_recovery_media",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface="dcent recovery verify",
        authority_note="Reads a regular image and manifest; no device or network access.",
    ),
    _interface(
        "am1-legacy-recovery.analyze",
        "dcent_toolbox.core.am1_legacy_external_media",
        "analyze_am1_legacy_bundle",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Exact local AM1 recovery-boot bundle analysis only.",
    ),
    _interface(
        "am2-xilinx-recovery.analyze",
        "dcent_toolbox.core.am2_xilinx_recovery",
        "analyze_am2_xilinx_recovery",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface="dcent recovery xilinx",
        authority_note="Verifies one exact held source without output or device contact.",
    ),
    _interface(
        "am2-xilinx-held.analyze-one",
        "dcent_toolbox.core.am2_xilinx_held_media_census",
        "analyze_xilinx_held_media",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface="dcent recovery xilinx-held",
        authority_note="Bounded outer-archive analysis; no extraction or materialization.",
    ),
    _interface(
        "am2-xilinx-held.analyze-corpus",
        "dcent_toolbox.core.am2_xilinx_held_media_census",
        "analyze_xilinx_held_media_corpus",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Runs the same no-output analyzer over every pinned held profile.",
    ),
    _interface(
        "am2-x17-recovery.analyze",
        "dcent_toolbox.core.am2_x17_inner_media",
        "analyze_am2_x17_inner_media",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Analyzes exact inner recovery media and writer bytes as evidence only.",
    ),
    _interface(
        "amlogic-vendor-sd.analyze",
        "dcent_toolbox.core.amlogic_vendor_sd_bundle",
        "analyze_amlogic_vendor_sd_bundle",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Admits one incomplete vendor SD bundle without extraction or action.",
    ),
    _interface(
        "whatsminer-asicdip-imagewty.analyze",
        "dcent_toolbox.core.whatsminer_asicdip_recovery",
        "analyze_whatsminer_asicdip_recovery",
        RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Exact IMAGEWTY host analysis; all recovery execution remains denied.",
    ),
)


_EVIDENCE_ANALYZERS: Final = (
    _interface(
        "bcb100-recovery-evidence.analyze",
        "dcent_toolbox.core.bcb100_external_media_evidence",
        "analyze_bcb100_held_corpus",
        RecoveryInterfaceKind.EVIDENCE_ANALYZER,
        authority_note="Inventories held BCB100 recovery prerequisites; no bootable bytes are produced.",
    ),
    _interface(
        "cv1835-recovery-components.load-verified",
        "dcent_toolbox.core.cv1835_bcb100_variant_evidence",
        "load_verified_cv1835_recovery_components",
        RecoveryInterfaceKind.EVIDENCE_ANALYZER,
        authority_note="Returns exact held component bytes for host preparation only.",
    ),
)


_HOST_PLANNERS: Final = (
    _interface(
        "amlogic-resolved-sd.plan",
        "dcent_toolbox.core.amlogic_resolved_sd_inputs",
        "plan_s19k_aml_sd_sources",
        RecoveryInterfaceKind.HOST_PLANNER,
        existing_surface="dcent recovery amlogic-vendor --vendor-source",
        authority_note="Legacy S19k-only API: resolves its exact named source pair without output or install authority.",
    ),
    _interface(
        "install-cli-recovery.resolve-route",
        "dcent_toolbox.cli.commands.install",
        "_revert_route_for_firmware",
        RecoveryInterfaceKind.HOST_PLANNER,
        public_symbol=False,
        host_analysis=False,
        authority_note="Returns route metadata only; it does not run the selected command.",
    ),
    _interface(
        "install-cli-recovery.resolve-command",
        "dcent_toolbox.cli.commands.install",
        "_revert_command_for_firmware",
        RecoveryInterfaceKind.HOST_PLANNER,
        public_symbol=False,
        host_analysis=False,
        authority_note="Back-compat SSH command lookup; no target contact or execution.",
    ),
    _interface(
        "cv1835-recovery.plan-transaction",
        "dcent_toolbox.core.cv1835_bcb100_recovery_plan",
        "plan_cv1835_recovery_transaction",
        RecoveryInterfaceKind.HOST_PLANNER,
        authority_note="Builds a typed non-executable plan from held bytes.",
    ),
    _interface(
        "bcb100-recovery.plan-bootstrap",
        "dcent_toolbox.core.cv1835_bcb100_recovery_plan",
        "plan_bcb100_recovery_bootstrap",
        RecoveryInterfaceKind.HOST_PLANNER,
        implementation_state=ImplementationState.NO_ACTION_PLAN,
        authority_note="Explicit no-build/no-executor stop plan.",
    ),
    _interface(
        "bitmain-bb-recovery.plan-sd",
        "dcent_toolbox.bitmain_bb.bitmain_bb_recover",
        "plan_sd_card_recovery",
        RecoveryInterfaceKind.HOST_PLANNER,
        implementation_state=ImplementationState.NO_ACTION_PLAN,
        host_analysis=False,
        authority_note="Returns notes only; emits no write command.",
    ),
    _interface(
        "bitmain-bb-recovery.plan-nand",
        "dcent_toolbox.bitmain_bb.bitmain_bb_recover",
        "plan_nand_recovery",
        RecoveryInterfaceKind.HOST_PLANNER,
        implementation_state=ImplementationState.NO_ACTION_PLAN,
        host_analysis=False,
        authority_note="Destructive intent marker with an empty command tuple.",
    ),
    _interface(
        "bitmain-bb-recovery.plan-pic",
        "dcent_toolbox.bitmain_bb.bitmain_bb_pic_recover",
        "plan_pic_recovery",
        RecoveryInterfaceKind.HOST_PLANNER,
        implementation_state=ImplementationState.NO_ACTION_PLAN,
        host_analysis=False,
        authority_note="PIC recovery placeholder; emits no commands or bus access.",
    ),
    _interface(
        "braiins-recovery.build-restore-command",
        "dcent_toolbox.core.braiins_revert",
        "build_restore2factory_command",
        RecoveryInterfaceKind.HOST_PLANNER,
        host_analysis=False,
        authority_note="Formats the restore2factory invocation without executing it or contacting a miner.",
    ),
    _interface(
        "braiins-recovery.build-entry-commands",
        "dcent_toolbox.core.braiins_revert",
        "build_recovery_entry_commands",
        RecoveryInterfaceKind.HOST_PLANNER,
        host_analysis=False,
        authority_note="Formats retained recovery-entry commands without contacting a miner.",
    ),
    _interface(
        "braiins-recovery.plan-revert",
        "dcent_toolbox.core.braiins_revert",
        "plan_revert_to_stock",
        RecoveryInterfaceKind.HOST_PLANNER,
        authority_note="Local proof-ladder planning; no live transport.",
    ),
    _interface(
        "vnish-recovery.plan-revert",
        "dcent_toolbox.unlocks.vnish_api_install",
        "plan_vnish_revert_to_stock",
        RecoveryInterfaceKind.HOST_PLANNER,
        host_analysis=False,
        authority_note="Formats REST/SSH intent locally; the IP is not contacted.",
    ),
)


_HOST_MATERIALIZERS: Final = (
    _interface(
        "am3-aml-vendor-sd-recovery.prepare",
        "dcent_toolbox.core.am3aml_install",
        "prepare_vendor_sd_recovery",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        requires_explicit_execute=True,
        existing_surface="dcent recovery amlogic-vendor",
        authority_note="Exact stock/default or eleven named two-source ordinary host profiles; no board/install admission or device orchestration.",
    ),
    _interface(
        "amlogic-resolved-sd.prepare",
        "dcent_toolbox.core.amlogic_resolved_sd_inputs",
        "prepare_s19k_aml_sd_inputs",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        requires_explicit_execute=True,
        existing_surface="dcent recovery amlogic-vendor --vendor-source --execute",
        authority_note="Legacy S19k-only API: fresh ordinary five-file input set, pending separate independent readback.",
    ),
    _interface(
        "recovery-media.produce",
        "dcent_toolbox.core.recovery_media",
        "produce_recovery_media",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        existing_surface="dcent recovery media",
        authority_note="May create a regular .img and manifest; rejects raw-device paths.",
    ),
    _interface(
        "am1-legacy-recovery.materialize",
        "dcent_toolbox.core.am1_legacy_external_media",
        "build_am1_legacy_external_media",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        authority_note="Builds an Experimental regular FAT image and sidecar only.",
    ),
    _interface(
        "am2-xilinx-recovery.materialize",
        "dcent_toolbox.core.am2_xilinx_recovery",
        "prepare_am2_xilinx_recovery_artifact",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        requires_explicit_execute=True,
        requires_operator_confirmation=True,
        existing_surface="dcent recovery xilinx --execute",
        authority_note="Exclusively creates a regular image/manifest after vendor-installer acknowledgement.",
    ),
    _interface(
        "am2-x17-recovery.materialize",
        "dcent_toolbox.core.am2_x17_inner_media",
        "prepare_am2_x17_host_artifact",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        requires_explicit_execute=True,
        authority_note="May create an exact host directory; removable media remains unreachable.",
    ),
    _interface(
        "amlogic-vendor-sd.materialize",
        "dcent_toolbox.core.amlogic_vendor_sd_bundle",
        "materialize_amlogic_vendor_sd_bundle",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        requires_explicit_execute=True,
        requires_operator_confirmation=True,
        authority_note="Creates ordinary incomplete evidence files after explicit acknowledgement.",
    ),
    _interface(
        "cv1835-recovery.materialize-workspace",
        "dcent_toolbox.core.cv1835_bcb100_recovery_plan",
        "prepare_cv1835_recovery_workspace",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        authority_note="Creates exact host components and a non-executable manifest directory.",
    ),
)


_STUBS: Final = (
    _interface(
        "braiins-recovery.execute-stub",
        "dcent_toolbox.core.braiins_revert",
        "execute_revert_to_stock",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        network_contact=True, device_contact=True, target_persistent_write=True,
        host_regular_file_write=True, recovery_code_execution=True,
        requires_explicit_execute=True, requires_operator_confirmation=True,
        authority_note="Production ParamikoStockRevertAdapter drives exact saved-stock windows through checked cutoff, complete backup, readback and fw_setenv-only commits. No automatic reboot or live hardware claim.",
    ),
    _interface(
        "stock-onramp.stage-revert-kit",
        "dcent_toolbox.core.stock_onramp_backup",
        "stage_revert_kit",
        RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True,
        requires_explicit_execute=True,
        authority_note="Writes and reloads actual source/v1 partition bytes for the existing stock restore executor. Inventory-only calls still refuse; no signed vendor distribution, target mutation or boot proof is inferred.",
    ),
)


_AUTHORITY_BEARING: Final = (
    _interface(
        "revert-tui.external-script-orchestrator",
        "dcent_toolbox.tui.widgets.revert_to_stock_wizard",
        "RevertToStockWizard._run_revert_script",
        RecoveryInterfaceKind.EXTERNAL_SCRIPT_ORCHESTRATOR,
        public_symbol=False,
        host_analysis=False,
        host_regular_file_write=True,
        network_contact=True,
        device_contact=True,
        external_media_write=False,
        target_persistent_write=True,
        recovery_code_execution=True,
        existing_surface="TUI RevertToStockWizard",
        requires_operator_confirmation=True,
        authority_note=(
            "Runtime verifies pinned script/helper hashes and executes a private host snapshot. "
            "The worker itself checks typed/ProofLadder confirmation; the SSH transaction "
            "requires explicit --yes, exact unit/layout and independently pinned host key. "
            "No local hardware or external medium is opened."
        ),
    ),
    _interface(
        "recover-cli.run-safe-chain",
        "dcent_toolbox.cli.commands.recover",
        "run_recover",
        RecoveryInterfaceKind.DEVICE_VERIFIER,
        network_contact=True,
        device_contact=True,
        existing_surface="dcent recover",
        authority_note=(
            "Runs target doctor/fingerprint observations and an install plan; it does "
            "not execute unlock, backup, install, recovery, or persistent writes."
        ),
    ),
    _interface(
        "install-cli-recovery.verify-stock",
        "dcent_toolbox.cli.commands.install",
        "_wait_for_stock_bitmain",
        RecoveryInterfaceKind.DEVICE_VERIFIER,
        public_symbol=False,
        network_contact=True,
        device_contact=True,
        authority_note="Polls and fingerprints the target after revert; performs no write itself.",
    ),
    _interface(
        "vnish-recovery.verify-stock",
        "dcent_toolbox.unlocks.vnish_api_install",
        "_detect_stock_after_revert",
        RecoveryInterfaceKind.DEVICE_VERIFIER,
        public_symbol=False,
        host_analysis=False,
        network_contact=True,
        device_contact=True,
        authority_note="Best-effort post-revert HTTP observation only; no persistent mutation.",
    ),
    _interface(
        "external-media.write-raw",
        "dcent_toolbox.core.sdcard_writer",
        "write_sdcard",
        RecoveryInterfaceKind.RAW_MEDIA_WRITER,
        external_media_write=True,
        device_contact=True,
        existing_surface="dcent sdcard write",
        authority_note="Direct calls write a raw removable/block device unless dry_run=True; confirmation is not universal.",
    ),
    _interface(
        "vnish-recovery.remove-primitive",
        "dcent_toolbox.unlocks.vnish_api_install",
        "vnish_remove_firmware",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        host_analysis=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        authority_note="Raw REST removal primitive has no operator-confirmation gate of its own.",
    ),
    _interface(
        "vnish-recovery.execute-revert",
        "dcent_toolbox.unlocks.vnish_api_install",
        "vnish_revert_to_stock",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        host_analysis=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        requires_explicit_execute=True,
        requires_operator_confirmation=True,
        authority_note="Confirmed REST/SSH revert can mutate boot state; accepted is not verified stock.",
    ),
    _interface(
        "amlogic-rootfs-recovery.restore",
        "dcent_toolbox.unlocks.firmware_backup",
        "restore_amlogic_rootfs_window",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        host_regular_file_write=True,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        existing_surface="dcent backup amlogic-restore",
        authority_note="Uploads a backup, erases/writes NAND over SSH, downloads readback, and writes a host manifest.",
    ),
    _interface(
        "install-cli-recovery.run-ssh-command",
        "dcent_toolbox.cli.commands.install",
        "_run_revert_ssh_command",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        public_symbol=False,
        host_analysis=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        existing_surface="internal dcent install --revert-to-stock executor",
        authority_note="Launches a supplied uninstall/recovery command over SSH; confirmation exists only in callers.",
    ),
    _interface(
        "install-cli-recovery.run-vnish-api",
        "dcent_toolbox.cli.commands.install",
        "_revert_vnish_api",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        public_symbol=False,
        host_analysis=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        existing_surface="internal dcent install --revert-to-stock VNish executor",
        authority_note="Authenticates, issues firmware/remove, and polls the target; caller owns confirmation.",
    ),
    _interface(
        "install-cli-recovery.run-one",
        "dcent_toolbox.cli.commands.install",
        "_revert_to_stock_one",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        public_symbol=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        existing_surface="internal dcent install --revert-to-stock per-target executor",
        authority_note="Even dry_run performs firmware detection; direct non-dry calls have no local confirmation gate.",
    ),
    _interface(
        "install-cli-recovery.auto-unlock-phase",
        "dcent_toolbox.cli.commands.install",
        "_run_auto_unlock_revert_phase",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        public_symbol=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        requires_operator_confirmation=True,
        existing_surface="internal dcent install --auto-unlock phase",
        authority_note="May invoke per-target revert before install; authority is inherited from the selected live route.",
    ),
    _interface(
        "install-cli-recovery.run-batch",
        "dcent_toolbox.cli.commands.install",
        "_run_revert_to_stock",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        public_symbol=False,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        requires_operator_confirmation=True,
        existing_surface="dcent install --revert-to-stock",
        authority_note="CLI gate plus batch orchestration; its dry-run still reaches per-target detection.",
    ),
    _interface(
        "stock-revert.prepare-unit",
        "dcent_toolbox.core.stock_revert_transaction",
        "prepare_revert",
        RecoveryInterfaceKind.DEVICE_VERIFIER,
        network_contact=True,
        device_contact=True,
        authority_note="Read-only exact observe/capture through the production SSH adapter or a test peer; complete before-images are persisted on the host before writes.",
        host_regular_file_write=True,
    ),
    _interface(
        "stock-revert.execute",
        "dcent_toolbox.core.stock_revert_transaction",
        "execute_revert",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        implementation_state=ImplementationState.IMPLEMENTED,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        requires_explicit_execute=True,
        requires_operator_confirmation=True,
        authority_note="Model-specific window restore plus fw_setenv-only env flip driven through an adapter; env rows are never raw-written.",
    ),
    _interface(
        "stock-revert.resume",
        "dcent_toolbox.core.stock_revert_transaction",
        "resume_revert",
        RecoveryInterfaceKind.DEVICE_RECOVERY_EXECUTOR,
        implementation_state=ImplementationState.IMPLEMENTED,
        network_contact=True,
        device_contact=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        requires_explicit_execute=True,
        requires_operator_confirmation=True,
        authority_note="Power-loss/transport-drop recovery entry; torn windows are re-driven and the env script replays idempotently.",
    ),
)


# Exact current public source additions; metadata only, never a route dispatcher.
_CURRENT_SOURCE_INTERFACES = (
    _interface('source.am2_first_install_executor.use_recovery_client_key', 'dcent_toolbox.core.am2_first_install_executor',
        'use_recovery_client_key', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Select only the original install session's protected client credential."),
    _interface('source.am2_first_install_executor.validate_recovery_inputs', 'dcent_toolbox.core.am2_first_install_executor',
        'validate_recovery_inputs', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Reuse the existing full-NAND verifier, without postinstall proof loops.'),
    _interface('source.am2_stock_recovery.build_stock_kernel_recovery', 'dcent_toolbox.core.am2_stock_recovery',
        'build_stock_kernel_recovery', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Prepare the exact stock kernel in the 13 MiB persistent backup window.'),
    _interface('source.am2_stock_recovery.decode_stock_kernel_recovery', 'dcent_toolbox.core.am2_stock_recovery',
        'decode_stock_kernel_recovery', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Validate a retained/readback container before restoring its kernel bytes.'),
    _interface('source.am3_bb_modern_boot.recovery_identity', 'dcent_toolbox.core.am3_bb_modern_boot',
        'recovery_identity', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.am3_bb_modern_boot.validate_recovery_pins', 'dcent_toolbox.core.am3_bb_modern_boot',
        'validate_recovery_pins', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.am3_bb_recovery_media.compose_recovery_media', 'dcent_toolbox.core.am3_bb_recovery_media',
        'compose_recovery_media', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, existing_surface='dcent bb-recovery-media compose',
        authority_note='Compose and independently inspect a local recovery-only image; no miner, device or NAND authority.'),
    _interface('source.am3_bb_recovery_media.inspect_recovery_media', 'dcent_toolbox.core.am3_bb_recovery_media',
        'inspect_recovery_media', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, existing_surface='dcent bb-recovery-media inspect',
        authority_note='Materialize only private temporary partition copies for inspection; authenticate only the retained recovery bundle.'),
    _interface('source.classic_aml_candidate.recover_candidate', 'dcent_toolbox.core.classic_aml_candidate',
        'recover_candidate', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Restore the exact preserved original to a new host file after replay.'),
    _interface('source.classic_aml_loader.recover_host', 'dcent_toolbox.core.classic_aml_loader',
        'recover_host', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Restore all original bytes into a fresh host directory; no boot commands.'),
    _interface('source.k230_factory_recovery.build_k230_factory_recovery_authorization', 'dcent_toolbox.core.k230_factory_recovery',
        'build_k230_factory_recovery_authorization', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Build canonical unsigned bytes for an offline recovery-key ceremony.'),
    _interface('source.k230_factory_recovery.build_k230_factory_recovery_operator_acknowledgement', 'dcent_toolbox.core.k230_factory_recovery',
        'build_k230_factory_recovery_operator_acknowledgement', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Build a separate exact-session operator consent record for signing.'),
    _interface('source.k230_factory_recovery.canonical_k230_factory_recovery_bytes', 'dcent_toolbox.core.k230_factory_recovery',
        'canonical_k230_factory_recovery_bytes', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Return the only admitted byte representation for signed manifests.'),
    _interface('source.k230_factory_recovery.canonical_k230_factory_recovery_components', 'dcent_toolbox.core.k230_factory_recovery',
        'canonical_k230_factory_recovery_components', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Validate and order the exact safety-critical runtime component set.'),
    _interface('source.k230_factory_recovery.canonical_k230_factory_recovery_operator_ack_bytes', 'dcent_toolbox.core.k230_factory_recovery',
        'canonical_k230_factory_recovery_operator_ack_bytes', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.k230_factory_recovery.k230_factory_recovery_component_identity', 'dcent_toolbox.core.k230_factory_recovery',
        'k230_factory_recovery_component_identity', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Bind both on-disk source and currently executing Python bytecode.'),
    _interface('source.k230_factory_recovery.k230_factory_recovery_operator_signature_message', 'dcent_toolbox.core.k230_factory_recovery',
        'k230_factory_recovery_operator_signature_message', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.k230_factory_recovery.k230_factory_recovery_signature_message', 'dcent_toolbox.core.k230_factory_recovery',
        'k230_factory_recovery_signature_message', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Domain-separate recovery authorization from every other signature.'),
    _interface('source.k230_factory_recovery.reverify_k230_factory_recovery_authorization', 'dcent_toolbox.core.k230_factory_recovery',
        'reverify_k230_factory_recovery_authorization', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Re-check retained signed bytes and expiry without filesystem lookup.'),
    _interface('source.k230_factory_recovery.validate_nano3_factory_recovery_artifact', 'dcent_toolbox.core.k230_factory_recovery',
        'validate_nano3_factory_recovery_artifact', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Admit only the held historical Nano 3 stock-restore container.'),
    _interface('source.k230_factory_recovery.verify_k230_factory_recovery_bundle', 'dcent_toolbox.core.k230_factory_recovery',
        'verify_k230_factory_recovery_bundle', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Verify the exact signed bundle and held recovery bytes without USB.'),
    _interface('source.k230_factory_recovery_consumption.consume_k230_factory_recovery_once', 'dcent_toolbox.core.k230_factory_recovery_consumption',
        'consume_k230_factory_recovery_once', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Atomically burn one authorization before the first USB open.'),
    _interface('source.k230_factory_recovery_consumption.default_k230_factory_recovery_ledger_root', 'dcent_toolbox.core.k230_factory_recovery_consumption',
        'default_k230_factory_recovery_ledger_root', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Return a per-user state root without accepting environment overrides.'),
    _interface('source.nano3_fixture_k230_session_recovery.recover_nano3_fixture_k230_completed_session', 'dcent_toolbox.core.nano3_fixture_k230_session_recovery',
        'recover_nano3_fixture_k230_completed_session', RecoveryInterfaceKind.DEVICE_VERIFIER,
        device_contact=True, authority_note='Observes an already-open, exact USB loader and binds a completed fixture session; does not upload or erase firmware.'),
    _interface('source.nano3_recovery_medium.canonical_nano3_recovery_capsule_bytes', 'dcent_toolbox.core.nano3_recovery_medium',
        'canonical_nano3_recovery_capsule_bytes', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium.canonical_nano3_recovery_medium_receipt_bytes', 'dcent_toolbox.core.nano3_recovery_medium',
        'canonical_nano3_recovery_medium_receipt_bytes', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium.parse_nano3_recovery_capsule', 'dcent_toolbox.core.nano3_recovery_medium',
        'parse_nano3_recovery_capsule', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium.parse_nano3_recovery_medium_receipt', 'dcent_toolbox.core.nano3_recovery_medium',
        'parse_nano3_recovery_medium_receipt', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium.verify_nano3_recovery_capsule', 'dcent_toolbox.core.nano3_recovery_medium',
        'verify_nano3_recovery_capsule', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium.verify_nano3_recovery_medium_receipt', 'dcent_toolbox.core.nano3_recovery_medium',
        'verify_nano3_recovery_medium_receipt', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium.verify_nano3_recovery_medium_set', 'dcent_toolbox.core.nano3_recovery_medium',
        'verify_nano3_recovery_medium_set', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Reverify raw recovery evidence and enforce one monotonic receipt chain.'),
    _interface('source.nano3_recovery_medium_v2.build_nano3_recovery_capsule_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'build_nano3_recovery_capsule_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.build_nano3_recovery_current_checkpoint_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'build_nano3_recovery_current_checkpoint_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.build_nano3_recovery_medium_receipt_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'build_nano3_recovery_medium_receipt_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.build_nano3_recovery_predecessor_checkpoint_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'build_nano3_recovery_predecessor_checkpoint_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.nano3_recovery_medium_attestation_binding_sha256', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'nano3_recovery_medium_attestation_binding_sha256', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.nano3_recovery_medium_correlation_sha256', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'nano3_recovery_medium_correlation_sha256', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.parse_nano3_recovery_capsule_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'parse_nano3_recovery_capsule_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.parse_nano3_recovery_current_checkpoint_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'parse_nano3_recovery_current_checkpoint_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.parse_nano3_recovery_medium_receipt_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'parse_nano3_recovery_medium_receipt_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.parse_nano3_recovery_predecessor_checkpoint_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'parse_nano3_recovery_predecessor_checkpoint_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.nano3_recovery_medium_v2.verify_nano3_recovery_medium_set_v2', 'dcent_toolbox.core.nano3_recovery_medium_v2',
        'verify_nano3_recovery_medium_set_v2', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Verify exact raw v2 evidence while returning no authority.'),
    _interface('source.nano3_recovery_medium_writer.compose_nano3_recovery_medium', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'compose_nano3_recovery_medium', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, existing_surface='dcent nano3-recovery build',
        authority_note='Emit the medium image + manifest as new regular host files (exclusive-create, compose-then-inspect); never a block device.'),
    _interface('source.nano3_recovery_medium_writer.import_nano3_recovery_medium', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'import_nano3_recovery_medium', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, existing_surface='dcent nano3-recovery import',
        authority_note='Import a composed medium set: verify, plan the rollback onto the nano3 K230 rail, and extract role artifacts as new host files; device flashing stays the separately-gated kburn rail.'),
    _interface('source.nano3_recovery_medium_writer.inspect_nano3_recovery_medium', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'inspect_nano3_recovery_medium', RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface='dcent nano3-recovery inspect',
        authority_note='Re-verify an existing medium image (and manifest) through the full payload inspector; read-only.'),
    _interface('source.nano3_recovery_medium_writer.load_nano3_recovery_inputs', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'load_nano3_recovery_inputs', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Read the seven role files from a directory through the bounded regular-file path.'),
    _interface('source.nano3_recovery_medium_writer.nano3_recovery_expected_bindings_from_record', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'nano3_recovery_expected_bindings_from_record', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Reconstruct typed expected bindings from the canonical record; the builder/inspector remain the authority.'),
    _interface('source.nano3_recovery_medium_writer.nano3_recovery_expected_bindings_record', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'nano3_recovery_expected_bindings_record', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Project typed expected bindings into the canonical JSON record.'),
    _interface('source.nano3_recovery_medium_writer.parse_nano3_recovery_medium_manifest', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'parse_nano3_recovery_medium_manifest', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Strictly parse a medium manifest; unknown sections and authority claims refuse.'),
    _interface('source.nano3_recovery_medium_writer.plan_nano3_recovery_medium', 'dcent_toolbox.core.nano3_recovery_medium_writer',
        'plan_nano3_recovery_medium', RecoveryInterfaceKind.HOST_PLANNER,
        authority_note='Pure G4 medium composition plan from the real builder; touches no file.'),
    _interface('source.nano3_recovery_payload.build_nano3_recovery_payload', 'dcent_toolbox.core.nano3_recovery_payload',
        'build_nano3_recovery_payload', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Build a deterministic prefix plus a separate blank journal reservation.'),
    _interface('source.nano3_recovery_payload.inspect_nano3_recovery_payload', 'dcent_toolbox.core.nano3_recovery_payload',
        'inspect_nano3_recovery_payload', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Inspect exact bytes while leaving the trailing journal explicitly opaque.'),
    _interface('source.nano3_recovery_set_binding.build_nano3_recovery_capsule_policy_binding', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'build_nano3_recovery_capsule_policy_binding', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Build an inert policy binding from exact raw policy fields.'),
    _interface('source.nano3_recovery_set_binding.build_nano3_recovery_set_binding', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'build_nano3_recovery_set_binding', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Build canonical bytes after validating the complete independent set.'),
    _interface('source.nano3_recovery_set_binding.canonical_nano3_recovery_set_binding_bytes', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'canonical_nano3_recovery_set_binding_bytes', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note="Serialize a mapping using the format's deterministic ASCII encoding."),
    _interface('source.nano3_recovery_set_binding.nano3_recovery_capsule_policy_sha256', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'nano3_recovery_capsule_policy_sha256', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Return the domain-separated digest of exact capsule policy fields.'),
    _interface('source.nano3_recovery_set_binding.nano3_recovery_set_binding_sha256', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'nano3_recovery_set_binding_sha256', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Return the v1 domain-separated digest of canonical binding bytes.'),
    _interface('source.nano3_recovery_set_binding.parse_nano3_recovery_set_binding', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'parse_nano3_recovery_set_binding', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Parse one strict closed-schema canonical recovery-set record.'),
    _interface('source.nano3_recovery_set_binding.verify_nano3_recovery_set_binding', 'dcent_toolbox.core.nano3_recovery_set_binding',
        'verify_nano3_recovery_set_binding', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Verify exact bytes in caller-asserted-current or historical mode.'),
    _interface('source.nopic_aml_candidate.recover_candidate', 'dcent_toolbox.core.nopic_aml_candidate',
        'recover_candidate', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Revalidate both target-matched artifacts and copy the original to a new file.'),
    _interface('source.nopic_aml_loader.recover_host', 'dcent_toolbox.core.nopic_aml_loader',
        'recover_host', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Restore all original bytes into a fresh host directory; no boot commands.'),
    _interface('source.recovery_media_publication.recovery_media_index', 'dcent_toolbox.core.recovery_media_publication',
        'recovery_media_index', RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface='dcent recovery catalog',
        authority_note='The per-rail recovery-media catalog document (pure; deterministic; no I/O) — closes the registration gap left by the round-5 catalog lane.'),
    _interface('source.recovery_media_publication.verify_recovery_media_index', 'dcent_toolbox.core.recovery_media_publication',
        'verify_recovery_media_index', RecoveryInterfaceKind.FORMAT_ANALYZER,
        existing_surface='dcent recovery catalog',
        authority_note='Fail-closed validation of a catalog document; returns the summary.'),
    _interface('source.recovery_script_source.materialize_pinned_recovery_script', 'dcent_toolbox.core.recovery_script_source',
        'materialize_pinned_recovery_script', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Yield a private ordinary-file snapshot; clean it up when the child exits.'),
    _interface('source.recovery_script_source.read_pinned_recovery_script', 'dcent_toolbox.core.recovery_script_source',
        'read_pinned_recovery_script', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Read one exact registered script and every independently pinned helper.'),
    _interface('source.s19k_nand_env_crc.emit_nandrecovery_env_fixture', 'dcent_toolbox._s19k_backup.s19k_nand_env_crc',
        'emit_nandrecovery_env_fixture', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Pure schema/identity parsing, encoding or verification; no device execution.'),
    _interface('source.am3_bb_recovery_media.has_recovery_label', 'dcent_toolbox.core.am3_bb_recovery_media',
        'has_recovery_label', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Inspect the label of a regular BBCtrl image.'),
    _interface('source.am3_bb_recovery_media.copy_signed_recovery_media', 'dcent_toolbox.core.am3_bb_recovery_media',
        'copy_signed_recovery_media', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Validate and copy signed RAM recovery media to an ordinary file.'),
    _interface('source.amlogic_stock_recovery_profiles.admit_stock_recovery', 'dcent_toolbox.core.amlogic_stock_recovery_profiles',
        'admit_stock_recovery', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Check exact target and archive pins and return admitted bytes.'),
    _interface('source.epic_powerplay_swu_package.analyze_powerplay_sdrecovery', 'dcent_toolbox.core.epic_powerplay_swu_package',
        'analyze_powerplay_sdrecovery', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Inspect the offline PowerPlay GPT layout.'),
    _interface('source.nopic_aml_candidate.recover_signed_original', 'dcent_toolbox.core.nopic_aml_candidate',
        'recover_signed_original', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Revalidate the pinned original and recover an ordinary host copy.'),
    _interface('source.nopic_nvdata_recovery.recover_nvdata_config', 'dcent_toolbox.core.nopic_nvdata_recovery',
        'recover_nvdata_config', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Recover configuration in an offline model with optional host output.'),
    _interface('source.s19_nopic_model_media.recover_package', 'dcent_toolbox.core.s19_nopic_model_media',
        'recover_package', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Publish replacement signed BOOT and preserve used model data in host files.'),
    _interface('source.s23_stock_recovery.inspect_amlogic_stock_recovery_source', 'dcent_toolbox.core.s23_stock_recovery',
        'inspect_amlogic_stock_recovery_source', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Inspect an exact stock BMU without creating a recovery directory.'),
    _interface('source.s23_stock_recovery.prepare_amlogic_stock_recovery', 'dcent_toolbox.core.s23_stock_recovery',
        'prepare_amlogic_stock_recovery', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Stage and verify an ordinary copy of the exact reviewed BMU.'),
    _interface('source.s23_stock_recovery.verify_amlogic_stock_recovery', 'dcent_toolbox.core.s23_stock_recovery',
        'verify_amlogic_stock_recovery', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Revalidate the existing ordinary-file recovery kit.'),
    _interface('source.s23e_model_media.recover', 'dcent_toolbox.core.s23e_model_media',
        'recover', RecoveryInterfaceKind.HOST_MATERIALIZER,
        host_regular_file_write=True, authority_note='Recover exact model media into a new ordinary output directory.'),
    _interface('source.t21_amlogic_oem_recovery.inspect_t21_amlogic_oem_recovery', 'dcent_toolbox.core.t21_amlogic_oem_recovery',
        'inspect_t21_amlogic_oem_recovery', RecoveryInterfaceKind.FORMAT_ANALYZER,
        authority_note='Inspect the exact OEM source without granting burn or boot authority.'),
    _interface('source.stock_onramp.refuse_class_c_recovery_enabler', 'dcent_toolbox.core.stock_onramp',
        'refuse_class_c_recovery_enabler', RecoveryInterfaceKind.HOST_PLANNER,
        authority_note='Returns an explicit lost-credential recovery-enabler refusal; no target contact or mutation.'),
)

RECOVERY_INTERFACES: Final[tuple[RecoveryInterface, ...]] = tuple(
    sorted(
        (
            *_FORMAT_ANALYZERS,
            *_EVIDENCE_ANALYZERS,
            *_HOST_PLANNERS,
            *_HOST_MATERIALIZERS,
            *_STUBS,
            *_AUTHORITY_BEARING,
            *_CURRENT_SOURCE_INTERFACES,
        ),
        key=lambda row: row.interface_id,
    )
)


RECOVERY_NAME_EXCLUSIONS: Final[tuple[RecoveryNameExclusion, ...]] = (
    RecoveryNameExclusion(
        "dcent_toolbox.core.amlogic_window_geometry.recovery_flag_eb_guard_function",
        "pure shell-snippet generator for the mtd5 recovery-flag eraseblock guard; performs no I/O or recovery operation",
    ),
    RecoveryNameExclusion(
        'dcent_toolbox.core.flash_readiness.dated_amlogic_stock_recovery_previews',
        'pure presentation of stock recovery commands for the selected release',
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.core.installer.amlogic_recovery_steps",
        "pure presentation tuple of Amlogic backup/restore guidance strings; performs no recovery operation",
    ),
    RecoveryNameExclusion(
        'dcent_toolbox.core.omniboard_rails.classify_recovery_rail',
        'pure presentation classification of supplied maturity metadata; no artifact parsing, recovery operation, or execution',
    ),
    RecoveryNameExclusion(
        'dcent_toolbox.core.vendor_origin.render_revert_safety_md',
        'pure presentation helper; formats existing revert-safety metadata as text without performing recovery or revert',
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.locked_install.amlogic_otg_unlock.recovery_date_is_pre_lock",
        "pure bootloader-date predicate; it parses no recovery artifact and performs no operation",
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.preflight.xil_install_gates.check_g7_ac_recovery_proof",
        "install preflight policy check; it is not a format analyzer, materializer, or executor",
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.tui.persona_bindings.app_action_open_recovery_wizard",
        "UI navigation action only; it opens a screen and performs no recovery operation",
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.cli.commands.install._print_revert_csv",
        "presentation helper only; it renders already-produced rows",
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.tui.persona_bindings.app_action_open_revert_to_stock_wizard",
        "UI navigation action only; it opens a screen and performs no revert",
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.tui.widgets.revert_to_stock_wizard._resolve_revert_script",
        "host path resolver validates exact pinned companion bytes; the separate worker owns execution",
    ),
    RecoveryNameExclusion(
        "dcent_toolbox.core.stock_revert_transaction._drive_restore_or_revert",
        "internal shared drive loop behind execute/resume; not independently addressable",
    ),
)


RECOVERY_INTERFACE_GAPS: Final[tuple[RecoveryInterfaceGap, ...]] = (
    RecoveryInterfaceGap(
        "dcent_toolbox.tui.widgets.recovery_wizard.RecoveryWizard._run_backup_then_install",
        "tui-submodal-orchestrator-not-normalized",
        "waits for the backup submodal and then opens InstallWizard, whose separately "
        "interactive _run_execute path can invoke install with yes=True and "
        "plan_only=False; one direct-call tuple would hide that delegated authority",
    ),
    RecoveryInterfaceGap(
        "manual-physical-recovery-boot",
        "no-toolbox-callable",
        "operator insertion, boot-selector, power-cycle, and observed recovery outcome are physical procedures, not source interfaces",
    ),
    RecoveryInterfaceGap(
        "dcent_toolbox.core.installer.execute_install",
        "route-polymorphic-install-dispatcher-excluded",
        "install and OTA routes have target-dependent authority and are not synthesized into a recovery interface",
    ),
)


def list_recovery_interfaces() -> tuple[RecoveryInterface, ...]:
    """Return the immutable sorted metadata tuple; never resolve a callable."""

    return RECOVERY_INTERFACES


def list_external_recovery_script_bindings() -> tuple[ExternalRecoveryScriptBinding, ...]:
    """Return exact companion-script metadata without resolving a path."""

    return EXTERNAL_RECOVERY_SCRIPT_BINDINGS


def find_recovery_interface(interface_id: str) -> RecoveryInterface | None:
    """Find metadata by exact id without importing or dispatching its symbol."""

    return next(
        (row for row in RECOVERY_INTERFACES if row.interface_id == interface_id),
        None,
    )
