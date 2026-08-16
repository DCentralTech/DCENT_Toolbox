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
    "dcentos/scripts/lib/revert_common.sh",
    "198a6bd784a915f9407c5c350abb9d52612e35ebeaa4d88a63136e493f893990",
)
_AM3_GEOMETRY_SOURCE: Final[tuple[str, str]] = (
    "dcentos/scripts/lib/am3_geometry.sh",
    "576530735ff1db88d5d3a12ae0e637dc07e705d70ad81ff5df853b07663ae41d",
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
                binding_id="external-revert-script.am1-s9",
                script_path="dcentos/scripts/revert_to_stock_s9.sh",
                mapped_families=("am1-s9",),
                source_sha256s=(
                    (
                        "dcentos/scripts/revert_to_stock_s9.sh",
                        "755e73d23b24e4a857fbddecc2674c72ce5ee962d112f47b01a1e0ebdd5ba25d",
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
                authority_note="Every invocation exits before inspecting input or invoking an external tool.",
            ),
            ExternalRecoveryScriptBinding(
                binding_id="external-revert-script.am2-xil",
                script_path="dcentos/scripts/revert_to_stock_xil.sh",
                mapped_families=("am2-s19jpro", "am2-xil"),
                source_sha256s=tuple(
                    sorted(
                        (
                            _COMMON_REVERT_SOURCE,
                            (
                                "dcentos/scripts/revert_to_stock_xil.sh",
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
                script_path="dcentos/scripts/revert_to_stock_am3_aml_s19jpro.sh",
                mapped_families=("am3-aml", "am3-aml-s19jpro"),
                source_sha256s=tuple(
                    sorted(
                        (
                            _AM3_GEOMETRY_SOURCE,
                            _COMMON_REVERT_SOURCE,
                            (
                                "dcentos/scripts/revert_to_stock_am3_aml_s19jpro.sh",
                                "ec0b19ecc30d9118a2ff1a59c0ca790bc58f79c748a9a998b1cc1d17abe66bdc",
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
                script_path="dcentos/scripts/revert_to_stock_am3_aml_t21.sh",
                mapped_families=("am3-aml-t21",),
                source_sha256s=tuple(
                    sorted(
                        (
                            _AM3_GEOMETRY_SOURCE,
                            _COMMON_REVERT_SOURCE,
                            (
                                "dcentos/scripts/revert_to_stock_am3_aml_t21.sh",
                                "9e8dca8705dd61788b7f6f4ed69d465d29fba0ab3d18234b501678619fe98622",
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
                binding_id="external-revert-script.am3-bb",
                script_path="dcentos/scripts/revert_to_stock_am335x_bb.sh",
                mapped_families=("am3-bb",),
                source_sha256s=(
                    (
                        "dcentos/scripts/revert_to_stock_am335x_bb.sh",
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
                script_path="dcentos/scripts/revert_to_stock_am335x_bb_s19jpro.sh",
                mapped_families=("am3-bb-s19jpro",),
                source_sha256s=(
                    (
                        "dcentos/scripts/revert_to_stock_am335x_bb_s19jpro.sh",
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
                script_path="dcentos/scripts/revert_to_stock_bcb100.sh",
                mapped_families=("bcb100",),
                source_sha256s=tuple(
                    sorted(
                        (
                            _COMMON_REVERT_SOURCE,
                            (
                                "dcentos/scripts/revert_to_stock_bcb100.sh",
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
        "dcent_toolbox.exploits.vnish_api_install",
        "plan_vnish_revert_to_stock",
        RecoveryInterfaceKind.HOST_PLANNER,
        host_analysis=False,
        authority_note="Formats REST/SSH intent locally; the IP is not contacted.",
    ),
)


_HOST_MATERIALIZERS: Final = (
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
        "am3-aml-vendor-sd-recovery.stub",
        "dcent_toolbox.core.am3aml_install",
        "prepare_vendor_sd_recovery",
        RecoveryInterfaceKind.UNIMPLEMENTED_STUB,
        implementation_state=ImplementationState.UNIMPLEMENTED,
        host_analysis=False,
        authority_note="Raises NotImplementedError; no vendor SD orchestration exists.",
    ),
    _interface(
        "braiins-recovery.execute-stub",
        "dcent_toolbox.core.braiins_revert",
        "execute_revert_to_stock",
        RecoveryInterfaceKind.UNIMPLEMENTED_STUB,
        implementation_state=ImplementationState.LIVE_ACTION_UNIMPLEMENTED,
        requires_explicit_execute=True,
        requires_operator_confirmation=True,
        authority_note="Dry-run/gates exist; the live SSH recovery drive raises NotImplementedError before contact.",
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
        external_media_write=True,
        target_persistent_write=True,
        recovery_code_execution=True,
        existing_surface="TUI RevertToStockWizard",
        authority_note=(
            "The exact pinned companion sources refuse the current --artifact argv before "
            "their network/device path. Runtime resolution does not enforce those hashes, "
            "however: DCENT_OS_SOURCE may supply a different fixed-relative script, which "
            "is executed at its full child authority. Typed acknowledgment and "
            "ProofLadderConfirm exist only in the caller."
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
        "dcent_toolbox.exploits.vnish_api_install",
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
        "dcent_toolbox.exploits.vnish_api_install",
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
        "dcent_toolbox.exploits.vnish_api_install",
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
        "dcent_toolbox.exploits.firmware_backup",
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
        ),
        key=lambda row: row.interface_id,
    )
)


RECOVERY_NAME_EXCLUSIONS: Final[tuple[RecoveryNameExclusion, ...]] = (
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
        "host path resolver only; external script execution is recorded as a gap",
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
        "braiins-restore2factory-live-drive",
        "live-action-unimplemented",
        "the registered core executor intentionally raises before contact after its dry-run and confirmation gates",
    ),
    RecoveryInterfaceGap(
        "am3-aml-vendor-sd-recovery-orchestration",
        "unimplemented-stub",
        "the registered public stub raises NotImplementedError and supplies no analyzer or materializer contract",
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
