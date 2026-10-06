# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Production-shaped S19k Pro Amlogic first-install executor.

The module deliberately separates *implementation presence* from mutation
authority.  A production capsule, exact per-unit recovery evidence, typed
operator authority, and two independently compiled flash interlocks are all
required before the injected transport is allowed to make even a connection.

The target-side stage1 is the sole NAND mutator.  The Toolbox does not carry a
second copy of the mtd5 erase/write algorithm: it transfers the release-bound,
reviewed stage1 and validates its typed preflight/install/restore receipts.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import shlex
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Final, Mapping, Optional, Protocol, Union

from dcent_toolbox.core import s19k_aml_first_install as sfi

__all__ = [
    "PRODUCTION_EXECUTOR_IMPLEMENTED",
    "PRODUCTION_EXECUTION_READY",
    "EXECUTOR_IMPLEMENTATION_ID",
    "EXECUTOR_SOURCE_RELATIVE",
    "EXECUTOR_CLI_SOURCE_RELATIVE",
    "EXECUTOR_SCHEMA",
    "DCENTOS_MUTATION_CONTRACT",
    "S19kExecutorError",
    "S19kProductionAdmission",
    "S19kExecutionAuthorization",
    "S19kStage1Authorization",
    "S19kConnectionReceipt",
    "S19kCustodyStageReceipt",
    "S19kInstallCustodyReceipt",
    "S19kStockRestartReceipt",
    "S19kTransferReceipt",
    "S19kTargetPreflight",
    "S19kStage1Receipt",
    "S19kExecutionResult",
    "S19kTargetTransport",
    "StrictSshConfig",
    "ParamikoS19kTargetTransport",
    "production_executor_contract",
    "admit_s19k_production_install",
    "execution_confirmation_token",
    "validate_execution_authorization",
    "stage1_signing_request_bundle",
    "export_stage1_signing_request",
    "load_stage1_authorization",
    "stage1_authorization_receipt",
    "execute_s19k_production_install",
]


# Stable, non-authorizing release-gate presence pin.  Neither this bit nor the
# contract metadata below is consulted as install authority.
PRODUCTION_EXECUTOR_IMPLEMENTED: Final = True
# Presence is deliberately distinct from release readiness.  These blockers
# cannot be bypassed by either CLEAR_FOR_FLASH switch.
PRODUCTION_EXECUTION_READY: Final = False
EXECUTOR_SCHEMA: Final = "dcent-toolbox.s19k-aml-production-executor/v1"
EXECUTOR_IMPLEMENTATION_ID: Final = "dcent-toolbox-s19k-aml-executor-posix-ssh-v1"
EXECUTOR_SOURCE_RELATIVE: Final = (
    "src/dcent_toolbox/core/s19k_aml_install_executor.py"
)
EXECUTOR_CLI_SOURCE_RELATIVE: Final = (
    "src/dcent_toolbox/cli/commands/s19k_aml_first_install.py"
)
REQUEST_SCHEMA: Final = "dcentos.s19k-stage1-request/v1"
STAGE1_RECEIPT_SCHEMA: Final = "dcentos.s19k-stage1-receipt/v1"
STAGE1_AUTHORIZATION_SCHEMA: Final = "dcentos.s19k-stage1-authorization/v1"
STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX: Final = (
    "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83"
)
RECOVERY_RECEIPT_SCHEMA: Final = "dcentos.s19k-persistent-recovery-verification/v1"
RECOVERY_RECEIPT_NAME: Final = "stock-recovery-verification.json"
BACKUP_LEDGER_NAME: Final = "BACKUP_LEDGER.txt"
IDENTITY_PROOF_NAME: Final = "identity_tuple_pre.txt"
RECOVERY_FLAG_ERASEBLOCK_NAME: Final = "recovery_flag_eb.bin"
RECOVERY_FLAG_INSTALL_CANDIDATE_NAME: Final = "recovery_flag_eb.0x01.bin"
TARGET_STAGE1_AUTHORIZER_NAME: Final = "s19k-stage1-authorizer"
CURRENT_CUSTODY_IDENTITY_PROFILE: Final = "live88_two_bhb56903_slots_2_3"
TARGET_WORK_ROOT: Final = "/tmp/dcent-s19k-first-install"
CUSTODY_TRIAL_PREFIX: Final = "/tmp/dcentrald_bench_t1_install_"
CUSTODY_TRANSCRIPT_NAME: Final = "runtime_install_custody_transcript"
CUSTODY_PENDING_NAME: Final = "runtime_active"
CUSTODY_TERMINAL_NAME: Final = "runtime_terminal_safeoff"
CUSTODY_SAFEOFF_NAME: Final = "runtime_safeoff_terminal_receipt"
CUSTODY_RESTART_COMPLETE_NAME: Final = "runtime_stock_restart_complete"
CUSTODY_RUNNER_SOURCE_RELATIVE: Final = (
    "dcentos/scripts/dcentrald_s19k_tmp_remote_run.sh"
)
CUSTODY_RESTART_SOURCE_RELATIVE: Final = (
    "dcentos/scripts/dcentrald_s19k_stock_restart_from_safeoff.sh"
)
INSTALL_CUSTODY_TRANSCRIPT_KEYS: Final = (
    "schema",
    "deploy_mode",
    "transcript_path",
    "transcript_mnt_id",
    "transcript_inode",
    "transcript_mode",
    "transcript_uid",
    "transcript_gid",
    "transcript_sha256",
    "transcript_bytes",
    "source_runtime_active_schema",
    "source_runtime_active_path",
    "source_runtime_active_sha256",
    "source_runtime_active_bytes",
    "pending_runtime_schema",
    "pending_runtime_path",
    "pending_runtime_sha256",
    "pending_runtime_bytes",
    "terminal_handoff_receipt_schema",
    "terminal_handoff_receipt_path",
    "terminal_handoff_receipt_sha256",
    "terminal_handoff_receipt_bytes",
    "safeoff_receipt_schema",
    "safeoff_receipt_path",
    "safeoff_receipt_sha256",
    "safeoff_receipt_bytes",
    "startup_c1_schema",
    "startup_c1_path",
    "startup_c1_sha256",
    "startup_c1_bytes",
    "startup_j1_schema",
    "startup_j1_path",
    "startup_j1_sha256",
    "startup_j1_bytes",
    "startup_j2_schema",
    "startup_j2_path",
    "startup_j2_sha256",
    "startup_j2_bytes",
    "startup_release_schema",
    "startup_release_path",
    "startup_release_sha256",
    "startup_release_bytes",
    "child_cmdline_sha256",
    "child_cmdline_bytes",
    "child_environment_sha256",
    "child_environment_bytes",
    "child_environment_count",
    "binary_sha256",
    "binary_bytes",
    "config_sha256",
    "config_bytes",
    "runner_sha256",
    "runner_bytes",
    "custody_observer_sha256",
    "custody_observer_bytes",
    "stock_restart_helper_sha256",
    "stock_restart_helper_bytes",
    "live_identity_schema",
    "live_identity_profile",
    "live_identity_sha256",
    "live_identity_model_sha256",
    "wrapper_exit_status",
    "success_marker_count",
    "pool_connection_count",
    "stratum_start_count",
    "uart_open_count",
    "full_frame_count",
    "bounded_tx_count",
    "dispatch_admitted_count",
    "asic_work_count",
    "reset_work_count",
    "mining_config",
    "uart_contract",
    "asic_contract",
    "reset_contract",
    "persistent_mutation",
    "publication",
)
STAGE1_SIGNING_REQUEST_SCHEMA: Final = "dcent-toolbox.s19k-stage1-signing-request/v1"
STAGE1_DETACHED_AUTHORIZATION_SCHEMA: Final = "dcent-toolbox.s19k-stage1-detached-authorization/v1"
STAGE1_REQUEST_MODES: Final = ("preflight", "install", "restore")
PRODUCTION_EXECUTION_BLOCKERS: Final = (
    "no production transition/stage1.sh is present in the reviewed approval registry",
    "the target stage1 internal CLEAR_FOR_FLASH gate remains false",
    "no reviewed ARMv7 stage1 authorizer has passed the exact target known-answer test",
    "the implemented custody bundle has no reviewed production pin or fresh instrumented live proof",
    "the reviewed custody/restart protocol is limited to Braiins and live88_two_bhb56903_slots_2_3, not the general S19k population",
    "the release image has no scope-bound authenticated one-time postboot witness channel",
    "both independently compiled Toolbox and dcentos mutation interlocks remain false",
)


@dataclass(frozen=True)
class _DcentosMutationContract:
    """Independent compiled input mirrored from the dcentos Rust contract."""

    schema: str = "dcentos.s19k-am3-mutation-contract/v1"
    relative_source: str = "dcentos/dcentrald/dcentrald-common/src/s19k_am3_install.rs"
    # Re-pinned 2026-09-15 after 143555234 ("complete S19k diagnostics and
    # signed XP packages"): the only Rust change is a +12/-6 test-module hunk
    # at :8453 (S37 stage-1/HAL assertions moved to the parameterized
    # board_target-scoped gpio437 polarity-table form). CLEAR_FOR_FLASH=false
    # and every typed execute-intent refusal are unchanged.
    source_sha256: str = "ec67dc982d2dbf343ef9944c71ab07f2de0f40494aba115b496ee5ac49f8f662"
    clear_for_flash: bool = False


# This is intentionally independent of s19k_aml_first_install.CLEAR_FOR_FLASH.
# Promotion requires a deliberate review and change in both places.
DCENTOS_MUTATION_CONTRACT = _DcentosMutationContract()


class S19kExecutorError(RuntimeError):
    """A fail-closed executor refusal, ambiguous failure, or recovery result."""


_ADMISSION_SEAL = object()


def _canonical_json(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def _canonical_stage1_request(value: object) -> bytes:
    """BusyBox-stage1 canonical form: pretty, sorted, ASCII, one key/line."""

    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_sha256(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or value != value.lower()
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise S19kExecutorError(f"{label} is not lowercase SHA-256")
    return value


def _regular_file(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        raise S19kExecutorError(f"{label} is missing, indirect, or not a file")
    return path


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_unique_ledger(path: Path) -> dict[str, str]:
    raw = _regular_file(path, BACKUP_LEDGER_NAME).read_text(encoding="utf-8")
    values: dict[str, str] = {}
    for line_number, raw_line in enumerate(raw.splitlines(), 1):
        if not raw_line or "=" not in raw_line:
            raise S19kExecutorError(f"{BACKUP_LEDGER_NAME} line {line_number} is not key=value")
        key, value = raw_line.split("=", 1)
        if not key or key in values:
            raise S19kExecutorError(f"{BACKUP_LEDGER_NAME} repeats or omits an authority key")
        values[key] = value
    return values


_RECOVERY_RECEIPT_KEYS = frozenset(
    {
        "schema",
        "claim",
        "session_id",
        "device_id",
        "authority_id",
        "operator_id",
        "observer_id",
        "contract_sha256",
        "layout_sha256",
        "backup_manifest_sha256",
        "rehearsal_sha256",
        "witness_sha256",
        "stock_bmu",
        "partitions",
        "separate_mutation_authority_verified",
        "stock_restore_rehearsal_verified",
        "original_bytes_restored",
        "terminal_safeoff_verified",
        "dcentos_write_observed",
        "dcentos_write_authorized",
        "mutation_authority_granted",
        "verification_id",
    }
)


def _load_recovery_receipt(path: Path) -> dict[str, object]:
    raw = _regular_file(path, RECOVERY_RECEIPT_NAME).read_bytes()
    try:
        receipt = json.loads(raw.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kExecutorError("stock recovery receipt is not ASCII JSON") from exc
    if not isinstance(receipt, dict) or set(receipt) != _RECOVERY_RECEIPT_KEYS:
        raise S19kExecutorError("stock recovery receipt key set is not exact v1")
    if raw != _canonical_json(receipt):
        raise S19kExecutorError("stock recovery receipt is not canonical JSON")
    verification_id = receipt.get("verification_id")
    unsigned = dict(receipt)
    unsigned.pop("verification_id", None)
    if verification_id != _sha256(_canonical_json(unsigned)):
        raise S19kExecutorError("stock recovery verification_id does not self-bind")
    if (
        receipt.get("schema") != RECOVERY_RECEIPT_SCHEMA
        or receipt.get("claim") != "stock-recovery-rehearsed-before-any-dcentos-write"
    ):
        raise S19kExecutorError("stock recovery receipt is not the exact verified claim")
    for name in (
        "separate_mutation_authority_verified",
        "stock_restore_rehearsal_verified",
        "original_bytes_restored",
        "terminal_safeoff_verified",
    ):
        if receipt.get(name) is not True:
            raise S19kExecutorError(f"stock recovery receipt lacks {name}=true")
    for name in (
        "dcentos_write_observed",
        "dcentos_write_authorized",
        "mutation_authority_granted",
    ):
        if receipt.get(name) is not False:
            raise S19kExecutorError(f"stock recovery receipt improperly claims {name}")
    for name in (
        "device_id",
        "authority_id",
        "contract_sha256",
        "layout_sha256",
        "backup_manifest_sha256",
        "rehearsal_sha256",
        "witness_sha256",
        "verification_id",
    ):
        _require_sha256(receipt.get(name), f"stock recovery {name}")
    return receipt


def _capsule_evidence(capsule_path: Path) -> tuple[dict[str, bytes], dict[str, object]]:
    files, _digest, _size = sfi._read_capsule_members(capsule_path)
    if not files:
        raise S19kExecutorError("capsule could not be safely reopened for execution")
    try:
        persistent = json.loads(files[sfi.PERSISTENT_IMAGE_VERIFICATION_MEMBER].decode("ascii"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kExecutorError("capsule persistent-image receipt disappeared") from exc
    if not isinstance(persistent, dict):
        raise S19kExecutorError("capsule persistent-image receipt is not an object")
    return files, persistent


def _capsule_manifest(files: Mapping[str, bytes]) -> dict[str, object]:
    try:
        manifest = json.loads(files[sfi.MANIFEST_MEMBER].decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kExecutorError("capsule manifest disappeared after inspection") from exc
    if not isinstance(manifest, dict):
        raise S19kExecutorError("capsule manifest is no longer an object")
    return manifest


def _custody_member_tuples(files: Mapping[str, bytes]) -> tuple[tuple[str, str, int], ...]:
    values: list[tuple[str, str, int]] = []
    for member in sorted(sfi.INSTALL_CUSTODY_MEMBERS.values()):
        try:
            data = files[member]
        except KeyError as exc:
            raise S19kExecutorError(f"capsule custody member disappeared: {member}") from exc
        values.append((member, _sha256(data), len(data)))
    return tuple(values)


@dataclass(frozen=True)
class S19kProductionAdmission:
    """Sealed offline admission for one capsule, recovery rail, and endpoint."""

    source_layout: str
    target_host: str
    target_host_key_sha256: str
    target_identity_sha256: str
    target_identity_profile: str
    capsule_path: str
    capsule_sha256: str
    rootfs_sha256: str
    rootfs_bytes: int
    stage1_sha256: str
    stage1_bytes: int
    stage1_implementation_id: str
    stage1_authorizer_sha256: str
    stage1_authorizer_bytes: int
    stage1_authorizer_implementation_id: str
    stage1_authorizer_target_kat_verified: bool
    install_custody_implementation_id: str
    install_custody_protocol: str
    install_custody_contract_sha256: str
    install_custody_members: tuple[tuple[str, str, int], ...]
    target_staging_budget_sha256: str
    target_staging_coexisting_capsule_member_bytes: int
    target_staging_per_unit_inputs_budget_bytes: int
    target_staging_working_free_reserve_bytes: int
    target_staging_required_tmp_free_bytes: int
    rootfs_readback_mode: str
    persistent_image_verification_id: str
    stock_recovery_verification_id: str
    stock_recovery_device_id: str
    stock_recovery_receipt_sha256: str
    artifact_dir: str
    backup_ledger_sha256: str
    mtd5_backup_sha256: str
    nand_env_sha256: str
    nandrecovery_env_sha256: str
    recovery_flag_eraseblock_sha256: str
    recovery_flag_install_candidate_sha256: str
    original_recovery_flag_byte: int
    request_sha256: str
    install_request_sha256: str
    restore_request_sha256: str
    scope_id: str
    _request_bytes: bytes = field(default=b"", repr=False, compare=False)
    _request_base_bytes: bytes = field(default=b"", repr=False, compare=False)
    _seal: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class S19kExecutionAuthorization:
    """Exact, one-use operator authority for one sealed execution scope."""

    scope_id: str
    target_identity_sha256: str
    allow_exact_install: bool
    acknowledge_stock_restore: bool
    acknowledge_safeoff_custody: bool
    acknowledge_postboot_witness_required: bool
    accept_dual_clear_for_flash: bool
    confirmation_token: str


_STAGE1_AUTHORIZATION_SEAL = object()


@dataclass(frozen=True)
class S19kStage1Authorization:
    """Verified detached authorization over all three exact requests.

    The production Toolbox never accepts or loads the release private key.
    This sealed value can only be built by consuming a detached-signature
    bundle and verifying every signature against the compiled public-key pin.
    """

    scope_id: str
    public_key_hex: str
    signing_request_id: str
    authorization_id: str
    preflight_request_sha256: str
    preflight_signature: bytes = field(repr=False)
    install_request_sha256: str = ""
    install_signature: bytes = field(default=b"", repr=False)
    restore_request_sha256: str = ""
    restore_signature: bytes = field(default=b"", repr=False)
    _receipt_bytes: bytes = field(default=b"", repr=False, compare=False)
    _seal: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class S19kConnectionReceipt:
    target_host: str
    host_key_sha256: str
    authenticated_user: str
    target_tmp_available_bytes: int
    target_staging_required_tmp_free_bytes: int
    target_staging_capacity_verified: bool


@dataclass(frozen=True)
class S19kCustodyStageReceipt:
    scope_id: str
    trial_dir: str
    mode: str
    physical_safeoff_contract: str
    install_custody_members: tuple[tuple[str, str, int], ...]


@dataclass(frozen=True)
class S19kInstallCustodyReceipt:
    scope_id: str
    trial_dir: str
    schema: str
    deploy_mode: str
    physical_safeoff_contract: str
    reset_contract: str
    transcript_sha256: str
    transcript_bytes: int
    pending_sha256: str
    pending_bytes: int
    terminal_sha256: str
    terminal_bytes: int
    safeoff_sha256: str
    safeoff_bytes: int
    live_identity_profile: str
    wrapper_exit_status: int
    success_marker_count: int
    pool_connection_count: int
    stratum_start_count: int
    uart_open_count: int
    asic_work_count: int
    reset_work_count: int
    persistent_mutation: bool


@dataclass(frozen=True)
class S19kStockRestartReceipt:
    scope_id: str
    trial_dir: str
    schema: str
    disposition: str
    pending_sha256: str
    pending_bytes: int
    helper_sha256: str
    helper_bytes: int
    dcent_direct_hardware_or_flash_writer: bool
    next_authority: str


@dataclass(frozen=True)
class S19kTransferReceipt:
    scope_id: str
    request_sha256: str
    install_request_sha256: str
    restore_request_sha256: str
    preflight_signature_sha256: str
    install_signature_sha256: str
    restore_signature_sha256: str
    stage1_sha256: str
    stage1_bytes: int
    stage1_authorizer_sha256: str
    stage1_authorizer_bytes: int
    rootfs_sha256: str
    rootfs_bytes: int
    stock_recovery_receipt_sha256: str
    recovery_flag_eraseblock_sha256: str
    recovery_flag_install_candidate_sha256: str
    install_custody_members: tuple[tuple[str, str, int], ...]
    per_unit_staged_input_bytes: int
    per_unit_inputs_budget_bytes: int


@dataclass(frozen=True)
class S19kTargetPreflight:
    scope_id: str
    request_sha256: str
    board_target: str
    source_layout: str
    target_identity_sha256: str
    stock_recovery_device_id: str
    proc_mtd_names: tuple[str, ...]
    proc_mtd_sizes: tuple[int, ...]
    physical_mtd5_base: int
    mtd5_name: str
    mtd5_erasesize: int
    mtd5_bad_blocks: int
    effective_uid: int
    gpio437_value: int
    hash_power_off: bool
    cooling_custody_ready: bool
    writes_performed: bool = False


@dataclass(frozen=True)
class S19kStage1Receipt:
    """Exact durable receipt emitted by the sole target-side NAND mutator."""

    authority_token_sha256: str
    authorization_public_key_hex: str
    authorization_schema: str
    authorization_signature_sha256: str
    authorization_verified: bool
    authorization_verifier: str
    board_target: str
    capsule_sha256: str
    claim_file: str
    clear_for_flash_internal: bool
    clear_for_flash_request: bool
    exit_code: int
    failure_code: str
    fixture_mutation_performed: bool
    geometry_verified: bool
    identity_record_sha256: str
    identity_verified: bool
    implementation_id: str
    install_commit_verified: bool
    last_completed_step: str
    latest_receipt_file: str
    log_file: str
    mode: str
    mtd5_backup_sha256: str
    mtd5_base_hex: str
    mutation_started: bool
    nand_env_backup_sha256: str
    nand_erase_performed: bool
    nand_write_performed: bool
    nandrecovery_env_sha256: str
    operation_log_file: str
    operation_log_sha256: str
    original_recovery_flag: int
    persistent_image_verification_id: str
    postboot_proof_required: bool
    receipt_file: str
    recovery_flag_candidate_sha256: str
    recovery_flag_original_sha256: str
    recovery_flag_readback: int
    request_schema: str
    request_sha256: str
    restore_required: bool
    rootfs_bytes: int
    rootfs_readback_bytes: int
    rootfs_readback_mode: str
    rootfs_readback_sha256: str
    rootfs_sha256: str
    safeoff_gpio: int
    safeoff_value: int
    safeoff_verified: bool
    schema: str
    scope_id: str
    simulation: bool
    source_layout: str
    stage1_bytes: int
    stage1_authorizer_bytes: int
    stage1_authorizer_observed_bytes: int
    stage1_authorizer_observed_sha256: str
    stage1_authorizer_pinned_bytes: int
    stage1_authorizer_pinned_sha256: str
    stage1_authorizer_sha256: str
    stage1_authorizer_target_kat_verified: bool
    stage1_authorizer_verified: bool
    stage1_protocol_schema: str
    stage1_sha256: str
    state: str
    state_file: str
    stock_process_state: str
    stock_recovery_armed: bool
    stock_recovery_device_id: str
    stock_recovery_receipt_sha256: str
    stock_recovery_verification_id: str
    terminal: bool
    tmp_available_kib: int
    tmp_capacity_verified: bool
    tmp_reserve_kib: int
    tmp_runtime_extra_max_bytes: int
    transferred_inputs_verified: bool
    writes_authorized: bool
    zero_bad_blocks_verified: bool


@dataclass(frozen=True)
class S19kExecutionResult:
    scope_id: str
    target_host: str
    state: str = "install_commit_verified_no_reboot_postboot_witness_required"
    capsule_sha256: str = ""
    rootfs_sha256: str = ""
    target_identity_sha256: str = ""
    authority_claim_sha256: str = ""
    rootfs_readback_verified: bool = True
    persistent_cold_boot_verified: bool = False
    postboot_witness_required: bool = True
    recovery_required: bool = False
    release_authority_granted: bool = False
    generic_future_authority_granted: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


class S19kTargetTransport(Protocol):
    """Narrow host/target seam; methods may contact only the admitted host."""

    @property
    def target_host(self) -> str: ...

    @property
    def host_key_sha256(self) -> str: ...

    def open(self, admission: S19kProductionAdmission) -> S19kConnectionReceipt: ...

    def stage_custody(
        self,
        admission: S19kProductionAdmission,
        *,
        custody_artifacts: Mapping[str, bytes],
    ) -> S19kCustodyStageReceipt: ...

    def install_custody(
        self, admission: S19kProductionAdmission
    ) -> S19kInstallCustodyReceipt: ...

    def transfer(
        self,
        admission: S19kProductionAdmission,
        *,
        request: bytes,
        stage1: bytes,
        stage1_authorizer: bytes,
        custody_artifacts: Mapping[str, bytes],
        rootfs_path: Path,
        stage1_authorization: S19kStage1Authorization,
    ) -> S19kTransferReceipt: ...

    def preflight(self, admission: S19kProductionAdmission) -> S19kStage1Receipt: ...

    def install(self, admission: S19kProductionAdmission) -> S19kStage1Receipt: ...

    def restart_stock_before_mutation(
        self,
        admission: S19kProductionAdmission,
    ) -> S19kStockRestartReceipt: ...

    def discover(
        self, admission: S19kProductionAdmission, mode: str
    ) -> Optional[S19kStage1Receipt]: ...

    def restore_stock(
        self, admission: S19kProductionAdmission, artifact_dir: Path
    ) -> S19kStage1Receipt: ...

    def close(self) -> None: ...


def production_executor_contract() -> dict[str, object]:
    """Machine-readable implementation metadata; explicitly non-authorizing."""

    return {
        "schema": EXECUTOR_SCHEMA,
        "implementation_id": EXECUTOR_IMPLEMENTATION_ID,
        "executor_source": EXECUTOR_SOURCE_RELATIVE,
        "cli_source": EXECUTOR_CLI_SOURCE_RELATIVE,
        "implemented": PRODUCTION_EXECUTOR_IMPLEMENTED,
        "production_execution_ready": PRODUCTION_EXECUTION_READY,
        "authorizes_execution": False,
        "target_mutator": "release-bound reviewed transition/stage1.sh only",
        "stage1_schema": sfi.STAGE1_PROTOCOL_SCHEMA,
        "toolbox_clear_for_flash": sfi.CLEAR_FOR_FLASH,
        "dcentos_mutation_contract": asdict(DCENTOS_MUTATION_CONTRACT),
        "dual_interlock_independent": True,
        "one_shot_authority": "durable O_EXCL claim before mutation",
        "stage1_authorization_custody": (
            "detached signatures only; the Toolbox never loads the release private key"
        ),
        "online_release_private_key_loaded": False,
        "offline_detached_stage1_authorization_required": True,
        "safeoff_custody_transition_implemented": True,
        "pre_mutation_stock_restart_recovery_implemented": True,
        "scoped_postinstall_witness_implemented": False,
        "safeoff_runner_source": CUSTODY_RUNNER_SOURCE_RELATIVE,
        "stock_restart_source": CUSTODY_RESTART_SOURCE_RELATIVE,
        "postinstall_witness_source": None,
        "postboot_state": "separate authenticated witness required",
        "target_staging_capacity_check": "strict df -Pk before any transfer",
        "target_staging_per_unit_inputs_budget_bytes": (
            sfi.TARGET_STAGING_PER_UNIT_INPUTS_BUDGET_BYTES
        ),
        "target_staging_working_free_reserve_bytes": (
            sfi.TARGET_STAGING_WORKING_FREE_RESERVE_BYTES
        ),
        "rootfs_readback_mode": sfi.TARGET_STAGING_ROOTFS_READBACK_MODE,
        "blockers": list(PRODUCTION_EXECUTION_BLOCKERS),
    }


def _verify_backup_artifacts(
    artifact_dir: Path,
    persistent_receipt: Mapping[str, object],
    expected_identity_sha256: str,
) -> dict[str, object]:
    if artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise S19kExecutorError("rollback artifact dir is missing or indirect")
    basic, problems = sfi._admit_backup_artifact_dir(artifact_dir)
    if problems:
        raise S19kExecutorError("rollback artifact dir refused: " + "; ".join(problems))

    ledger_path = artifact_dir / BACKUP_LEDGER_NAME
    ledger = _parse_unique_ledger(ledger_path)
    required = {
        "schema": "dcentos.amlogic-backup/v1",
        "board_target_package": "am3-s19k",
        "identity_proof_schema": "dcentos.amlogic-identity-tuple/v1",
        "identity_proof_file": IDENTITY_PROOF_NAME,
        "clear_for_flash": "false",
        "nand_env": sfi.NAND_ENV_BACKUP_NAME,
        "mtd5_window": sfi.MTD5_BACKUP_NAME,
        "nandrecovery_env": sfi.NANDRECOVERY_ENV_SIDECAR_NAME,
        "nandrecovery_env_crc_ok": "true",
        "nand_env_crc_ok": "true",
        "nand_env_bak_is_not_nandrecovery_env": "true",
        "mtd5_dump_bad_blocks": "padbad",
        "mtd5_dump_oob": "omitted",
        "mtd5_duplicate_read": "true",
        "mtd5_bad_block_count_before": "0",
        "mtd5_bad_block_count_after": "0",
        "mtd5_restore_bad_block_policy": "zero-only-admitted",
        "mtd5_len": str(sfi.S19K_AML_GEOMETRY.mtd5_len),
        "braiins_success_is_not_stock_go": "true",
        "mtd5_name": "system",
        "computed_mtd5_base": "0x06700000",
        "computed_rootfs_local": "0x05100000",
        "computed_flag_local": "0x04d00000",
    }
    for key, expected in required.items():
        if ledger.get(key) != expected:
            raise S19kExecutorError(f"{BACKUP_LEDGER_NAME} {key} is not exact")
    if ledger.get("identity_proof_variant") not in {"s19k", "s19kpro"}:
        raise S19kExecutorError("backup identity proof variant is not exact S19k")
    if ledger.get("board_target_source") == "live":
        if ledger.get("board_target") not in {
            "am3-s19k",
            "am3-s19kpro",
            "am3-aml-s19kpro",
        }:
            raise S19kExecutorError("live backup board_target is not exact S19k")
    elif ledger.get("board_target_source") == "package":
        if ledger.get("board_target"):
            raise S19kExecutorError("package-sourced backup invents a live board target")
    else:
        raise S19kExecutorError("backup board target source is neither live nor package")

    identity_path = _regular_file(artifact_dir / IDENTITY_PROOF_NAME, IDENTITY_PROOF_NAME)
    identity_sha = _file_sha256(identity_path)
    if ledger.get("identity_proof_sha256") != identity_sha:
        raise S19kExecutorError("identity tuple bytes do not match the backup ledger")
    if identity_sha != expected_identity_sha256:
        raise S19kExecutorError("requested target identity differs from backup evidence")

    for key, admitted_key in (
        ("nand_env_sha256", "nand_env_sha256"),
        ("mtd5_sha256", "mtd5_backup_sha256"),
        ("nandrecovery_env_sha256", "nandrecovery_env_sha256"),
    ):
        if ledger.get(key) != basic.get(admitted_key):
            raise S19kExecutorError(f"{BACKUP_LEDGER_NAME} {key} differs from file bytes")
    if (
        len(
            {
                str(basic["nand_env_sha256"]),
                str(basic["mtd5_backup_sha256"]),
                str(basic["nandrecovery_env_sha256"]),
            }
        )
        != 3
    ):
        raise S19kExecutorError("rollback artifact identities are not distinct")

    recovery = _load_recovery_receipt(artifact_dir / RECOVERY_RECEIPT_NAME)
    if recovery["verification_id"] != persistent_receipt.get(
        "stock_recovery_verification_id"
    ) or recovery["device_id"] != persistent_receipt.get("stock_recovery_device_id"):
        raise S19kExecutorError(
            "per-unit recovery receipt does not exact-join the production image receipt"
        )

    flag_path = _regular_file(
        artifact_dir / RECOVERY_FLAG_ERASEBLOCK_NAME,
        RECOVERY_FLAG_ERASEBLOCK_NAME,
    )
    flag_bytes = flag_path.read_bytes()
    if len(flag_bytes) != sfi.S19K_AML_GEOMETRY.erase_size:
        raise S19kExecutorError("recovery flag eraseblock is not exactly 128 KiB")
    if flag_bytes[0] != sfi.S19K_AML_GEOMETRY.recovery_flag_first_boot:
        raise S19kExecutorError("original recovery flag byte is not exact 0x02")
    if basic.get("recovery_flag_byte_observed") != flag_bytes[0]:
        raise S19kExecutorError("full-mtd5 backup and recovery flag leaf disagree")
    if any(byte != 0xFF for byte in flag_bytes[1:]):
        raise S19kExecutorError("original recovery flag eraseblock tail is not all 0xff")
    flag_sha = _sha256(flag_bytes)
    if (
        ledger.get("recovery_flag_eraseblock") != RECOVERY_FLAG_ERASEBLOCK_NAME
        or ledger.get("recovery_flag_eraseblock_sha256") != flag_sha
        or ledger.get("recovery_flag_eraseblock_byte0") != "0x02"
        or ledger.get("recovery_flag_eraseblock_exclusive") != "true"
    ):
        raise S19kExecutorError("backup ledger does not exact-bind recovery flag eraseblock")
    candidate = bytes((sfi.S19K_AML_GEOMETRY.recovery_flag_installed,)) + flag_bytes[1:]
    candidate_sha = _sha256(candidate)
    return {
        **basic,
        "backup_ledger_sha256": _file_sha256(ledger_path),
        "target_identity_sha256": identity_sha,
        "stock_recovery_verification_id": recovery["verification_id"],
        "stock_recovery_device_id": recovery["device_id"],
        "stock_recovery_receipt_sha256": _file_sha256(artifact_dir / RECOVERY_RECEIPT_NAME),
        "recovery_flag_eraseblock_sha256": flag_sha,
        "recovery_flag_install_candidate_sha256": candidate_sha,
        "recovery_flag_install_candidate": candidate,
    }


def admit_s19k_production_install(
    capsule_path: Union[str, os.PathLike[str]],
    artifact_dir: Union[str, os.PathLike[str]],
    *,
    source_layout: str,
    target_host: str,
    target_host_key_sha256: str,
    target_identity_sha256: str,
    target_identity_profile: str,
) -> S19kProductionAdmission:
    """Build a sealed offline execution admission; performs no transport I/O."""

    source = sfi.canonical_s19k_aml_source(source_layout)
    try:
        host = str(ipaddress.ip_address(target_host.strip()))
    except ValueError as exc:
        raise S19kExecutorError("target_host must be one exact IP address") from exc
    host_key = _require_sha256(target_host_key_sha256, "target host key")
    target_identity = _require_sha256(target_identity_sha256, "target identity")
    identity_profile = str(target_identity_profile or "").strip()
    capsule = _regular_file(Path(capsule_path), "production capsule")
    artifacts = Path(artifact_dir)

    report = sfi.inspect_s19k_aml_capsule(capsule)
    if report.verdict != "capsule_ready" or not report.production_execution_candidate:
        detail = "; ".join(report.failures) or report.verdict
        raise S19kExecutorError(f"production capsule admission refused: {detail}")
    if source not in report.accepted_source_layouts:
        raise S19kExecutorError("capsule does not authorize this exact source layout")
    if (
        report.install_custody_state != "verified"
        or report.install_custody_implementation_id
        != sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID
        or report.install_custody_protocol != sfi.INSTALL_CUSTODY_PROTOCOL
    ):
        raise S19kExecutorError("capsule lacks the exact reviewed install-custody bundle")
    files, persistent = _capsule_evidence(capsule)
    manifest = _capsule_manifest(files)
    rootfs = files[sfi.CANONICAL_ROOTFS_MEMBER]
    stage1 = files[sfi.STAGE1_MEMBER]
    stage1_authorizer = files[sfi.STAGE1_AUTHORIZER_MEMBER]
    custody_members = _custody_member_tuples(files)
    install_custody = manifest.get("install_custody")
    staging_budget = manifest.get("target_staging_budget")
    if not isinstance(install_custody, dict) or not isinstance(staging_budget, dict):
        raise S19kExecutorError("capsule custody/staging contract disappeared")
    if source not in install_custody.get("source_layouts", []):
        raise S19kExecutorError(
            "execution source lacks an audited SafeOff custody/stock-restart protocol"
        )
    if identity_profile not in install_custody.get("target_identity_profiles", []):
        raise S19kExecutorError(
            "target identity profile lacks an audited custody/restart implementation"
        )
    backup = _verify_backup_artifacts(artifacts, persistent, target_identity)

    if _sha256(rootfs) != report.persistent_image_sha256:
        raise S19kExecutorError("capsule rootfs changed after production inspection")
    request_base: dict[str, object] = {
        "authorization_schema": STAGE1_AUTHORIZATION_SCHEMA,
        "authorization_public_key_hex": STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX,
        "board_target": sfi.S19K_AML_TARGET,
        "source_layout": source,
        "identity_record_sha256": target_identity,
        "capsule_sha256": report.capsule_sha256,
        "rootfs_sha256": report.persistent_image_sha256,
        "rootfs_bytes": report.persistent_image_bytes,
        "stage1_sha256": _sha256(stage1),
        "stage1_bytes": len(stage1),
        "stage1_authorizer_sha256": _sha256(stage1_authorizer),
        "stage1_authorizer_bytes": len(stage1_authorizer),
        "persistent_image_verification_id": report.persistent_image_verification_id,
        "stock_recovery_verification_id": backup["stock_recovery_verification_id"],
        "stock_recovery_receipt_sha256": backup["stock_recovery_receipt_sha256"],
        "stock_recovery_device_id": backup["stock_recovery_device_id"],
        "mtd5_backup_sha256": backup["mtd5_backup_sha256"],
        "nand_env_backup_sha256": backup["nand_env_sha256"],
        "nandrecovery_env_sha256": backup["nandrecovery_env_sha256"],
        "recovery_flag_eraseblock_sha256": backup["recovery_flag_eraseblock_sha256"],
        "recovery_flag_install_candidate_sha256": backup["recovery_flag_install_candidate_sha256"],
        "original_recovery_flag": backup["recovery_flag_byte_observed"],
        "mtd5_base_hex": "0x06700000",
        "mtd5_len": sfi.S19K_AML_GEOMETRY.mtd5_len,
        "rootfs_mtd": sfi.S19K_AML_GEOMETRY.rootfs_mtd,
        "rootfs_local_offset_hex": "0x05100000",
        "rootfs_window_hex": "0x02800000",
        "rootfs_erase_count": sfi.S19K_AML_GEOMETRY.rootfs_erase_count,
        "eraseblock_size": sfi.S19K_AML_GEOMETRY.erase_size,
        "recovery_flag_local_offset_hex": "0x04D00000",
        "clear_for_flash": True,
    }
    scope_model = {
        "executor_schema": EXECUTOR_SCHEMA,
        "stage1_schema": sfi.STAGE1_PROTOCOL_SCHEMA,
        "capsule_sha256": report.capsule_sha256,
        "target_identity_sha256": target_identity,
        "target_identity_profile": identity_profile,
        "target_host": host,
        "target_host_key_sha256": host_key,
        "mtd5_backup_sha256": backup["mtd5_backup_sha256"],
        "stock_recovery_verification_id": backup["stock_recovery_verification_id"],
        "stage1_authorizer_sha256": _sha256(stage1_authorizer),
        "dcentos_mutation_contract_sha256": DCENTOS_MUTATION_CONTRACT.source_sha256,
        "install_custody_implementation_id": report.install_custody_implementation_id,
        "install_custody_contract_sha256": _sha256(_canonical_json(install_custody)),
        "target_staging_budget_sha256": _sha256(_canonical_json(staging_budget)),
        "target_staging_required_tmp_free_bytes": (report.target_staging_required_tmp_free_bytes),
    }
    scope_id = _sha256(_canonical_json(scope_model))
    token = f"S19K-AML-INSTALL/V2:{scope_id}:{target_identity}:{report.persistent_image_sha256}"
    request_model = {
        "schema": REQUEST_SCHEMA,
        "mode": "preflight",
        "scope_id": scope_id,
        "authority_token_sha256": _sha256(token.encode("ascii")),
        **request_base,
    }
    request_bytes = _canonical_stage1_request(request_model)
    request_sha = _sha256(request_bytes)
    request_base_bytes = _canonical_json(request_base)
    install_model = dict(request_model, mode="install")
    restore_model = dict(request_model, mode="restore")
    install_request_sha = _sha256(_canonical_stage1_request(install_model))
    restore_request_sha = _sha256(_canonical_stage1_request(restore_model))
    return S19kProductionAdmission(
        source_layout=source,
        target_host=host,
        target_host_key_sha256=host_key,
        target_identity_sha256=target_identity,
        target_identity_profile=identity_profile,
        capsule_path=str(capsule),
        capsule_sha256=report.capsule_sha256,
        rootfs_sha256=report.persistent_image_sha256,
        rootfs_bytes=report.persistent_image_bytes,
        stage1_sha256=_sha256(stage1),
        stage1_bytes=len(stage1),
        stage1_implementation_id=report.stage1_implementation_id,
        stage1_authorizer_sha256=_sha256(stage1_authorizer),
        stage1_authorizer_bytes=len(stage1_authorizer),
        stage1_authorizer_implementation_id=(report.stage1_authorizer_implementation_id),
        stage1_authorizer_target_kat_verified=(report.stage1_authorizer_target_kat_verified),
        install_custody_implementation_id=(report.install_custody_implementation_id),
        install_custody_protocol=report.install_custody_protocol,
        install_custody_contract_sha256=_sha256(_canonical_json(install_custody)),
        install_custody_members=custody_members,
        target_staging_budget_sha256=_sha256(_canonical_json(staging_budget)),
        target_staging_coexisting_capsule_member_bytes=(
            report.target_staging_coexisting_capsule_member_bytes
        ),
        target_staging_per_unit_inputs_budget_bytes=(
            report.target_staging_per_unit_inputs_budget_bytes
        ),
        target_staging_working_free_reserve_bytes=(
            report.target_staging_working_free_reserve_bytes
        ),
        target_staging_required_tmp_free_bytes=(report.target_staging_required_tmp_free_bytes),
        rootfs_readback_mode=report.rootfs_readback_mode,
        persistent_image_verification_id=report.persistent_image_verification_id,
        stock_recovery_verification_id=str(backup["stock_recovery_verification_id"]),
        stock_recovery_device_id=str(backup["stock_recovery_device_id"]),
        stock_recovery_receipt_sha256=str(backup["stock_recovery_receipt_sha256"]),
        artifact_dir=str(artifacts),
        backup_ledger_sha256=str(backup["backup_ledger_sha256"]),
        mtd5_backup_sha256=str(backup["mtd5_backup_sha256"]),
        nand_env_sha256=str(backup["nand_env_sha256"]),
        nandrecovery_env_sha256=str(backup["nandrecovery_env_sha256"]),
        recovery_flag_eraseblock_sha256=str(backup["recovery_flag_eraseblock_sha256"]),
        recovery_flag_install_candidate_sha256=str(
            backup["recovery_flag_install_candidate_sha256"]
        ),
        original_recovery_flag_byte=int(backup["recovery_flag_byte_observed"]),
        request_sha256=request_sha,
        install_request_sha256=install_request_sha,
        restore_request_sha256=restore_request_sha,
        scope_id=scope_id,
        _request_bytes=request_bytes,
        _request_base_bytes=request_base_bytes,
        _seal=_ADMISSION_SEAL,
    )


def _require_admission(admission: S19kProductionAdmission) -> None:
    if not isinstance(admission, S19kProductionAdmission) or admission._seal is not _ADMISSION_SEAL:
        raise S19kExecutorError("a fresh canonical S19k production admission is required")
    expected_members = tuple(sorted(sfi.INSTALL_CUSTODY_MEMBERS.values()))
    observed_members = tuple(item[0] for item in admission.install_custody_members)
    if (
        admission.install_custody_implementation_id
        != sfi.INSTALL_CUSTODY_IMPLEMENTATION_ID
        or admission.install_custody_protocol != sfi.INSTALL_CUSTODY_PROTOCOL
        or admission.source_layout != sfi.SOURCE_BRAIINS_AML_S19K
        or admission.target_identity_profile != CURRENT_CUSTODY_IDENTITY_PROFILE
        or observed_members != expected_members
    ):
        raise S19kExecutorError("sealed admission custody mode/member contract drifted")
    _require_sha256(
        admission.install_custody_contract_sha256,
        "sealed admission install-custody contract",
    )
    for member, digest, size in admission.install_custody_members:
        if member not in expected_members:
            raise S19kExecutorError("sealed admission contains a foreign custody member")
        _require_sha256(digest, f"sealed admission custody member {member}")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise S19kExecutorError("sealed admission custody member size is invalid")


def execution_confirmation_token(admission: S19kProductionAdmission) -> str:
    _require_admission(admission)
    return (
        f"S19K-AML-INSTALL/V2:{admission.scope_id}:"
        f"{admission.target_identity_sha256}:{admission.rootfs_sha256}"
    )


def _stage1_request_bytes(admission: S19kProductionAdmission, mode: str) -> bytes:
    _require_admission(admission)
    if mode not in {"preflight", "install", "restore"}:
        raise S19kExecutorError("stage1 request mode is not exact")
    try:
        base = json.loads(admission._request_base_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kExecutorError("sealed stage1 request base is corrupt") from exc
    if not isinstance(base, dict) or _canonical_json(base) != admission._request_base_bytes:
        raise S19kExecutorError("sealed stage1 request base is not canonical")
    model = {
        "schema": REQUEST_SCHEMA,
        "mode": mode,
        "scope_id": admission.scope_id,
        "authority_token_sha256": _sha256(execution_confirmation_token(admission).encode("ascii")),
        **base,
    }
    return _canonical_stage1_request(model)


def _stage1_request_sha256(admission: S19kProductionAdmission, mode: str) -> str:
    return _sha256(_stage1_request_bytes(admission, mode))


def stage1_signing_request_bundle(
    admission: S19kProductionAdmission,
) -> dict[str, bytes]:
    """Return the exact deterministic bundle an offline custodian signs.

    The bundle contains no private material and authorizes no target contact.
    Each detached signature must be returned as the sibling raw 64-byte
    ``.sig`` file.  The production Toolbox has no private-key loading API.
    """

    _require_admission(admission)
    requests = {
        f"request-{mode}.json": _stage1_request_bytes(admission, mode)
        for mode in STAGE1_REQUEST_MODES
    }
    ledger: dict[str, object] = {
        "schema": STAGE1_SIGNING_REQUEST_SCHEMA,
        "executor_schema": EXECUTOR_SCHEMA,
        "scope_id": admission.scope_id,
        "public_key_hex": STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX,
        "requests": {
            mode: {
                "member": f"request-{mode}.json",
                "sha256": _sha256(requests[f"request-{mode}.json"]),
                "bytes": len(requests[f"request-{mode}.json"]),
            }
            for mode in STAGE1_REQUEST_MODES
        },
        "private_key_must_remain_offline": True,
        "target_contact_authorized": False,
        "mutation_authority_granted": False,
    }
    ledger["request_bundle_id"] = _sha256(_canonical_json(ledger))
    return {"stage1-signing-request.json": _canonical_json(ledger), **requests}


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(str(path), flags, 0o600)
    except FileExistsError as exc:
        raise S19kExecutorError(f"refusing to overwrite {path.name}") from exc
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        # A partial authority artifact is intentionally left visible and can
        # never be mistaken for a complete canonical bundle.
        raise


def _fsync_directory(path: Path) -> None:
    """Durably publish a no-replace file on POSIX; Windows has no dir-fsync API."""

    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return
    descriptor = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def export_stage1_signing_request(
    admission: S19kProductionAdmission,
    output_dir: Union[str, os.PathLike[str]],
) -> dict[str, object]:
    """Materialize a new, non-overwriting offline signing-request bundle."""

    bundle = stage1_signing_request_bundle(admission)
    destination = Path(output_dir)
    if destination.exists() or destination.is_symlink():
        raise S19kExecutorError("stage1 signing-request output already exists")
    parent = destination.parent
    if parent.is_symlink() or not parent.is_dir():
        raise S19kExecutorError("stage1 signing-request parent is unavailable or indirect")
    destination.mkdir(mode=0o700)
    for name, data in sorted(bundle.items()):
        _write_exclusive(destination / name, data)
    _fsync_directory(destination)
    _fsync_directory(parent)
    ledger = json.loads(bundle["stage1-signing-request.json"].decode("ascii"))
    return {
        "state": "stage1_signing_requests_exported_offline",
        "directory": str(destination),
        "scope_id": admission.scope_id,
        "request_bundle_id": ledger["request_bundle_id"],
        "request_sha256": {
            mode: ledger["requests"][mode]["sha256"] for mode in STAGE1_REQUEST_MODES
        },
        "private_key_loaded": False,
        "target_contact": "none",
        "authorizes_execution": False,
    }


def _detached_authorization_model(
    admission: S19kProductionAdmission,
    signing_request_id: str,
    signatures: Mapping[str, bytes],
) -> dict[str, object]:
    return {
        "schema": STAGE1_DETACHED_AUTHORIZATION_SCHEMA,
        "scope_id": admission.scope_id,
        "public_key_hex": STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX,
        "signing_request_id": signing_request_id,
        "signatures": {
            mode: {
                "request_sha256": _stage1_request_sha256(admission, mode),
                "signature_sha256": _sha256(signatures[mode]),
            }
            for mode in STAGE1_REQUEST_MODES
        },
        "private_key_loaded_by_toolbox": False,
        "detached_signatures_verified": True,
        "reusable": False,
    }


def load_stage1_authorization(
    admission: S19kProductionAdmission,
    signature_dir: Union[str, os.PathLike[str]],
) -> S19kStage1Authorization:
    """Consume and verify exact detached signatures; never load a private key."""

    _require_admission(admission)
    directory = Path(signature_dir)
    if directory.is_symlink() or not directory.is_dir():
        raise S19kExecutorError("stage1 detached-signature dir is unavailable or indirect")
    expected_bundle = stage1_signing_request_bundle(admission)
    for name, expected in expected_bundle.items():
        if _regular_file(directory / name, name).read_bytes() != expected:
            raise S19kExecutorError(f"detached signing bundle {name} is not exact")
    ledger = json.loads(expected_bundle["stage1-signing-request.json"].decode("ascii"))
    signing_request_id = str(ledger["request_bundle_id"])
    signatures = {
        mode: _regular_file(
            directory / f"request-{mode}.json.sig",
            f"request-{mode}.json.sig",
        ).read_bytes()
        for mode in STAGE1_REQUEST_MODES
    }
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        public = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX)
        )
        for mode in STAGE1_REQUEST_MODES:
            if len(signatures[mode]) != 64:
                raise S19kExecutorError("stage1 request signature length is invalid")
            public.verify(signatures[mode], _stage1_request_bytes(admission, mode))
    except (ValueError, InvalidSignature) as exc:
        raise S19kExecutorError("stage1 detached signature is invalid") from exc
    receipt = _detached_authorization_model(admission, signing_request_id, signatures)
    authorization_id = _sha256(_canonical_json(receipt))
    receipt["authorization_id"] = authorization_id
    return S19kStage1Authorization(
        scope_id=admission.scope_id,
        public_key_hex=STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX,
        signing_request_id=signing_request_id,
        authorization_id=authorization_id,
        preflight_request_sha256=_stage1_request_sha256(admission, "preflight"),
        preflight_signature=signatures["preflight"],
        install_request_sha256=_stage1_request_sha256(admission, "install"),
        install_signature=signatures["install"],
        restore_request_sha256=_stage1_request_sha256(admission, "restore"),
        restore_signature=signatures["restore"],
        _receipt_bytes=_canonical_json(receipt),
        _seal=_STAGE1_AUTHORIZATION_SEAL,
    )


def stage1_authorization_receipt(
    authorization: S19kStage1Authorization,
) -> dict[str, object]:
    """Return the canonical verified detached-authorization receipt."""

    if (
        not isinstance(authorization, S19kStage1Authorization)
        or authorization._seal is not _STAGE1_AUTHORIZATION_SEAL
    ):
        raise S19kExecutorError("sealed stage1 detached authorization is required")
    try:
        value = json.loads(authorization._receipt_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S19kExecutorError("stage1 authorization receipt is corrupt") from exc
    if (
        not isinstance(value, dict)
        or _canonical_json(value) != authorization._receipt_bytes
        or value.get("authorization_id") != authorization.authorization_id
    ):
        raise S19kExecutorError("stage1 authorization receipt is not canonical")
    unsigned = dict(value)
    unsigned.pop("authorization_id", None)
    if authorization.authorization_id != _sha256(_canonical_json(unsigned)):
        raise S19kExecutorError("stage1 authorization receipt does not self-bind")
    return value


def _validate_stage1_authorization(
    admission: S19kProductionAdmission,
    authorization: S19kStage1Authorization,
) -> None:
    signing_ledger = json.loads(
        stage1_signing_request_bundle(admission)["stage1-signing-request.json"].decode("ascii")
    )
    if (
        not isinstance(authorization, S19kStage1Authorization)
        or authorization._seal is not _STAGE1_AUTHORIZATION_SEAL
        or authorization.scope_id != admission.scope_id
        or authorization.public_key_hex != STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX
        or authorization.signing_request_id != signing_ledger["request_bundle_id"]
        or not authorization.authorization_id
        or authorization.preflight_request_sha256 != admission.request_sha256
        or authorization.install_request_sha256 != admission.install_request_sha256
        or authorization.restore_request_sha256 != admission.restore_request_sha256
    ):
        raise S19kExecutorError("stage1 release authorization is absent or mismatched")
    receipt = stage1_authorization_receipt(authorization)
    signatures = {
        "preflight": authorization.preflight_signature,
        "install": authorization.install_signature,
        "restore": authorization.restore_signature,
    }
    expected_receipt = _detached_authorization_model(
        admission, authorization.signing_request_id, signatures
    )
    if (
        receipt.get("authorization_id") != _sha256(_canonical_json(expected_receipt))
        or {**expected_receipt, "authorization_id": receipt["authorization_id"]} != receipt
    ):
        raise S19kExecutorError("stage1 authorization receipt does not exact-join signatures")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        public = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX)
        )
        for mode, signature in (
            ("preflight", authorization.preflight_signature),
            ("install", authorization.install_signature),
            ("restore", authorization.restore_signature),
        ):
            if len(signature) != 64:
                raise S19kExecutorError("stage1 request signature length is invalid")
            public.verify(signature, _stage1_request_bytes(admission, mode))
    except (ValueError, InvalidSignature) as exc:
        raise S19kExecutorError("stage1 request signature is invalid") from exc


def _validate_authorization(
    admission: S19kProductionAdmission,
    authorization: S19kExecutionAuthorization,
) -> None:
    if not isinstance(authorization, S19kExecutionAuthorization):
        raise S19kExecutorError("exact S19k execution authorization is required")
    if (
        authorization.scope_id != admission.scope_id
        or authorization.target_identity_sha256 != admission.target_identity_sha256
        or authorization.allow_exact_install is not True
        or authorization.acknowledge_stock_restore is not True
        or authorization.acknowledge_safeoff_custody is not True
        or authorization.acknowledge_postboot_witness_required is not True
        or authorization.accept_dual_clear_for_flash is not True
        or authorization.confirmation_token != execution_confirmation_token(admission)
    ):
        raise S19kExecutorError("execution authorization is absent, broad, or mismatched")


def validate_execution_authorization(
    admission: S19kProductionAdmission,
    authorization: S19kExecutionAuthorization,
) -> None:
    """Public offline authority check used by the CLI before transport setup."""

    _require_admission(admission)
    _validate_authorization(admission, authorization)


def _authority_claim_path(admission: S19kProductionAdmission) -> Path:
    return Path(admission.artifact_dir) / ".authority-spent" / (admission.scope_id + ".json")


def _existing_claim_refuses(admission: S19kProductionAdmission) -> None:
    path = _authority_claim_path(admission)
    if path.exists() or path.is_symlink():
        raise S19kExecutorError("one-shot execution authority was already consumed")


def _claim_authority(
    admission: S19kProductionAdmission,
    stage1_authorization: S19kStage1Authorization,
) -> tuple[Path, str]:
    claim_path = _authority_claim_path(admission)
    claim_dir = claim_path.parent
    if claim_dir.is_symlink():
        raise S19kExecutorError("authority journal directory is indirect")
    claim_dir.mkdir(mode=0o700, exist_ok=True)
    if claim_dir.is_symlink() or not claim_dir.is_dir():
        raise S19kExecutorError("authority journal directory is unavailable")
    payload = _canonical_json(
        {
            "schema": "dcent-toolbox.s19k-one-shot-authority-claim/v1",
            "scope_id": admission.scope_id,
            "request_sha256": admission.request_sha256,
            "stage1_signing_request_id": stage1_authorization.signing_request_id,
            "stage1_authorization_id": stage1_authorization.authorization_id,
            "capsule_sha256": admission.capsule_sha256,
            "target_identity_sha256": admission.target_identity_sha256,
            "state": "consumed-before-mutation",
            "reusable": False,
        }
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(str(claim_path), flags, 0o600)
    except FileExistsError as exc:
        raise S19kExecutorError("one-shot execution authority was already consumed") from exc
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        _fsync_directory(claim_dir)
    except BaseException:
        # Do not remove an ambiguous claim: fail closed against replay.
        raise
    return claim_path, _sha256(payload)


def _validate_connection(admission: S19kProductionAdmission, receipt: object) -> None:
    if not isinstance(receipt, S19kConnectionReceipt) or (
        receipt.target_host != admission.target_host
        or receipt.host_key_sha256 != admission.target_host_key_sha256
        or receipt.authenticated_user != "root"
        or receipt.target_staging_required_tmp_free_bytes
        != admission.target_staging_required_tmp_free_bytes
        or receipt.target_tmp_available_bytes < admission.target_staging_required_tmp_free_bytes
        or receipt.target_staging_capacity_verified is not True
    ):
        raise S19kExecutorError(
            "transport connection/trust or pre-transfer /tmp capacity is not exact"
        )


def _custody_trial_dir(admission: S19kProductionAdmission) -> str:
    return CUSTODY_TRIAL_PREFIX + admission.scope_id


def _custody_member_identity(
    admission: S19kProductionAdmission, role: str
) -> tuple[str, str, int]:
    member = sfi.INSTALL_CUSTODY_MEMBERS[role]
    for identity in admission.install_custody_members:
        if identity[0] == member:
            return identity
    raise S19kExecutorError(f"sealed admission lacks install-custody role {role}")


def _validate_custody_stage(
    admission: S19kProductionAdmission, receipt: object
) -> None:
    expected = S19kCustodyStageReceipt(
        scope_id=admission.scope_id,
        trial_dir=_custody_trial_dir(admission),
        mode=sfi.INSTALL_CUSTODY_MODE,
        physical_safeoff_contract=sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
        install_custody_members=admission.install_custody_members,
    )
    if not isinstance(receipt, S19kCustodyStageReceipt) or receipt != expected:
        raise S19kExecutorError("staged install-custody path or member readback is not exact")


def _validate_install_custody(
    admission: S19kProductionAdmission, receipt: object
) -> S19kInstallCustodyReceipt:
    if not isinstance(receipt, S19kInstallCustodyReceipt):
        raise S19kExecutorError("install-custody receipt type is not exact")
    if (
        receipt.scope_id != admission.scope_id
        or receipt.trial_dir != _custody_trial_dir(admission)
        or receipt.schema != sfi.INSTALL_CUSTODY_TRANSCRIPT_SCHEMA
        or receipt.deploy_mode != sfi.INSTALL_CUSTODY_MODE
        or receipt.physical_safeoff_contract
        != sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT
        or receipt.reset_contract != sfi.INSTALL_CUSTODY_RESET_CONTRACT
        or receipt.live_identity_profile != admission.target_identity_profile
        or receipt.wrapper_exit_status != 0
        or receipt.success_marker_count != 1
        or receipt.pool_connection_count != 0
        or receipt.stratum_start_count != 0
        or receipt.uart_open_count != 0
        or receipt.asic_work_count != 0
        or receipt.reset_work_count != 0
        or receipt.persistent_mutation is not False
    ):
        raise S19kExecutorError("install-custody mode/physical/no-work receipt is not exact")
    for label, digest, size in (
        ("transcript", receipt.transcript_sha256, receipt.transcript_bytes),
        ("pending", receipt.pending_sha256, receipt.pending_bytes),
        ("terminal", receipt.terminal_sha256, receipt.terminal_bytes),
        ("safeoff", receipt.safeoff_sha256, receipt.safeoff_bytes),
    ):
        _require_sha256(digest, f"install-custody {label}")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise S19kExecutorError(f"install-custody {label} byte size is invalid")
    return receipt


def _validate_stock_restart(
    admission: S19kProductionAdmission,
    receipt: object,
    custody: Optional[S19kInstallCustodyReceipt] = None,
) -> None:
    helper = _custody_member_identity(admission, "stock_restart_helper")
    if not isinstance(receipt, S19kStockRestartReceipt):
        raise S19kExecutorError("pre-mutation stock-restart receipt type is not exact")
    if (
        receipt.scope_id != admission.scope_id
        or receipt.trial_dir != _custody_trial_dir(admission)
        or receipt.schema != "dcentos.s19k-stock-restart-complete/v4"
        or receipt.disposition != "stock-restart-proven"
        or receipt.helper_sha256 != helper[1]
        or receipt.helper_bytes != helper[2]
        or receipt.dcent_direct_hardware_or_flash_writer is not False
        or receipt.next_authority != "terminal-finalizer-only"
        or (custody is not None and receipt.pending_sha256 != custody.pending_sha256)
        or (custody is not None and receipt.pending_bytes != custody.pending_bytes)
    ):
        raise S19kExecutorError("pre-mutation stock-restart receipt is not exact")
    _require_sha256(receipt.pending_sha256, "stock-restart pending")
    if receipt.pending_bytes <= 0:
        raise S19kExecutorError("stock-restart pending byte size is invalid")


def _per_unit_staged_input_bytes(
    admission: S19kProductionAdmission,
    authorization: S19kStage1Authorization,
) -> int:
    artifact_dir = Path(admission.artifact_dir)
    recovery_receipt = (
        _regular_file(artifact_dir / RECOVERY_RECEIPT_NAME, RECOVERY_RECEIPT_NAME).stat().st_size
    )
    return (
        sum(len(_stage1_request_bytes(admission, mode)) for mode in STAGE1_REQUEST_MODES)
        + len(authorization.preflight_signature)
        + len(authorization.install_signature)
        + len(authorization.restore_signature)
        + (2 * sfi.S19K_AML_GEOMETRY.erase_size)
        + recovery_receipt
    )


def _validate_transfer(
    admission: S19kProductionAdmission,
    authorization: S19kStage1Authorization,
    receipt: object,
) -> None:
    per_unit_bytes = _per_unit_staged_input_bytes(admission, authorization)
    if per_unit_bytes > admission.target_staging_per_unit_inputs_budget_bytes:
        raise S19kExecutorError("per-unit staged inputs exceed the signed 512 KiB budget")
    if not isinstance(receipt, S19kTransferReceipt) or receipt != S19kTransferReceipt(
        scope_id=admission.scope_id,
        request_sha256=admission.request_sha256,
        install_request_sha256=admission.install_request_sha256,
        restore_request_sha256=admission.restore_request_sha256,
        preflight_signature_sha256=_sha256(authorization.preflight_signature),
        install_signature_sha256=_sha256(authorization.install_signature),
        restore_signature_sha256=_sha256(authorization.restore_signature),
        stage1_sha256=admission.stage1_sha256,
        stage1_bytes=admission.stage1_bytes,
        stage1_authorizer_sha256=admission.stage1_authorizer_sha256,
        stage1_authorizer_bytes=admission.stage1_authorizer_bytes,
        rootfs_sha256=admission.rootfs_sha256,
        rootfs_bytes=admission.rootfs_bytes,
        stock_recovery_receipt_sha256=admission.stock_recovery_receipt_sha256,
        recovery_flag_eraseblock_sha256=admission.recovery_flag_eraseblock_sha256,
        recovery_flag_install_candidate_sha256=(admission.recovery_flag_install_candidate_sha256),
        install_custody_members=admission.install_custody_members,
        per_unit_staged_input_bytes=per_unit_bytes,
        per_unit_inputs_budget_bytes=admission.target_staging_per_unit_inputs_budget_bytes,
    ):
        raise S19kExecutorError("remote transfer readback did not exact-match admitted bytes")


def _validate_stage1_common(
    admission: S19kProductionAdmission,
    receipt: object,
    mode: str,
    authorization: S19kStage1Authorization,
) -> S19kStage1Receipt:
    if not isinstance(receipt, S19kStage1Receipt):
        raise S19kExecutorError(f"stage1 {mode} receipt type is not exact")
    expected_request_sha = _stage1_request_sha256(admission, mode)
    signature = {
        "preflight": authorization.preflight_signature,
        "install": authorization.install_signature,
        "restore": authorization.restore_signature,
    }[mode]
    expected_paths = {
        "claim_file": f"stage1-{mode}.claim",
        "latest_receipt_file": "stage1-receipt.json",
        "log_file": f"stage1-{mode}.log",
        "operation_log_file": f"stage1-{mode}-operations.log",
        "receipt_file": f"stage1-{mode}-receipt.json",
        "state_file": f"stage1-{mode}-state",
    }
    for field_name, expected in expected_paths.items():
        if getattr(receipt, field_name) != expected:
            raise S19kExecutorError(f"stage1 {mode} {field_name} is not scope-local")
    if (
        receipt.schema != STAGE1_RECEIPT_SCHEMA
        or receipt.request_schema != REQUEST_SCHEMA
        or receipt.authorization_schema != STAGE1_AUTHORIZATION_SCHEMA
        or receipt.authorization_public_key_hex != STAGE1_AUTHORIZATION_PUBLIC_KEY_HEX
        or receipt.authorization_verified is not True
        or receipt.authorization_signature_sha256 != _sha256(signature)
        or receipt.authorization_verifier != TARGET_STAGE1_AUTHORIZER_NAME
        or receipt.stage1_protocol_schema != sfi.STAGE1_PROTOCOL_SCHEMA
        or receipt.mode != mode
        or receipt.scope_id != admission.scope_id
        or receipt.request_sha256 != expected_request_sha
        or receipt.authority_token_sha256
        != _sha256(execution_confirmation_token(admission).encode("ascii"))
        or receipt.board_target != sfi.S19K_AML_TARGET
        or receipt.source_layout != admission.source_layout
        or receipt.identity_record_sha256 != admission.target_identity_sha256
        or receipt.capsule_sha256 != admission.capsule_sha256
        or receipt.rootfs_sha256 != admission.rootfs_sha256
        or receipt.rootfs_bytes != admission.rootfs_bytes
        or receipt.stage1_sha256 != admission.stage1_sha256
        or receipt.stage1_bytes != admission.stage1_bytes
        or receipt.stage1_authorizer_sha256 != admission.stage1_authorizer_sha256
        or receipt.stage1_authorizer_bytes != admission.stage1_authorizer_bytes
        or receipt.stage1_authorizer_observed_sha256 != admission.stage1_authorizer_sha256
        or receipt.stage1_authorizer_observed_bytes != admission.stage1_authorizer_bytes
        or receipt.stage1_authorizer_pinned_sha256 != admission.stage1_authorizer_sha256
        or receipt.stage1_authorizer_pinned_bytes != admission.stage1_authorizer_bytes
        or receipt.stage1_authorizer_verified is not True
        or receipt.stage1_authorizer_target_kat_verified
        is not admission.stage1_authorizer_target_kat_verified
        or receipt.implementation_id != admission.stage1_implementation_id
        or receipt.persistent_image_verification_id != admission.persistent_image_verification_id
        or receipt.stock_recovery_verification_id != admission.stock_recovery_verification_id
        or receipt.stock_recovery_device_id != admission.stock_recovery_device_id
        or receipt.stock_recovery_receipt_sha256 != admission.stock_recovery_receipt_sha256
        or receipt.mtd5_backup_sha256 != admission.mtd5_backup_sha256
        or receipt.nand_env_backup_sha256 != admission.nand_env_sha256
        or receipt.nandrecovery_env_sha256 != admission.nandrecovery_env_sha256
        or receipt.recovery_flag_original_sha256 != admission.recovery_flag_eraseblock_sha256
        or receipt.recovery_flag_candidate_sha256
        != admission.recovery_flag_install_candidate_sha256
        or receipt.original_recovery_flag != admission.original_recovery_flag_byte
        or receipt.mtd5_base_hex != "0x06700000"
        or receipt.safeoff_gpio != 437
        or receipt.safeoff_value != 1
        or receipt.clear_for_flash_request is not True
        or receipt.simulation is not False
        or receipt.terminal is not True
        or receipt.tmp_capacity_verified is not True
        or receipt.tmp_available_kib < 4096
        or receipt.tmp_reserve_kib != 4096
        or receipt.tmp_runtime_extra_max_bytes != 524288
        or not _require_sha256(receipt.operation_log_sha256, "stage1 operation log")
    ):
        raise S19kExecutorError(f"stage1 {mode} receipt does not exact-join admission")
    return receipt


def _validate_preflight(
    admission: S19kProductionAdmission,
    authorization: S19kStage1Authorization,
    receipt: object,
) -> S19kStage1Receipt:
    value = _validate_stage1_common(admission, receipt, "preflight", authorization)
    if (
        value.state != "preflight_verified_no_write"
        or value.exit_code != 0
        or value.clear_for_flash_internal is not True
        or value.geometry_verified is not True
        or value.identity_verified is not True
        or value.transferred_inputs_verified is not True
        or value.zero_bad_blocks_verified is not True
        or value.safeoff_verified is not True
        or value.mutation_started is not False
        or value.writes_authorized is not False
        or value.install_commit_verified is not False
        or value.restore_required is not False
        or value.stock_recovery_armed is not False
        or value.postboot_proof_required is not True
        or value.fixture_mutation_performed is not False
        or value.nand_erase_performed is not False
        or value.nand_write_performed is not False
        or value.rootfs_readback_mode != "none"
    ):
        raise S19kExecutorError(
            "stage1 preflight is not exact, read-only, internally cleared, and fail-safe"
        )
    return value


def _validate_install(
    admission: S19kProductionAdmission,
    authorization: S19kStage1Authorization,
    receipt: object,
) -> S19kStage1Receipt:
    value = _validate_stage1_common(admission, receipt, "install", authorization)
    if (
        value.state != "installed_commit_verified_no_reboot"
        or value.exit_code != 0
        or value.clear_for_flash_internal is not True
        or value.geometry_verified is not True
        or value.identity_verified is not True
        or value.transferred_inputs_verified is not True
        or value.zero_bad_blocks_verified is not True
        or value.safeoff_verified is not True
        or value.mutation_started is not True
        or value.writes_authorized is not True
        or value.install_commit_verified is not True
        or value.restore_required is not False
        or value.stock_recovery_armed is not False
        or value.rootfs_readback_sha256 != admission.rootfs_sha256
        or value.rootfs_readback_bytes != admission.rootfs_bytes
        or value.recovery_flag_readback != sfi.S19K_AML_GEOMETRY.recovery_flag_installed
        or value.postboot_proof_required is not True
        or value.fixture_mutation_performed is not False
        or value.nand_erase_performed is not True
        or value.nand_write_performed is not True
        or value.rootfs_readback_mode != "named-fifo-sha256"
    ):
        raise S19kExecutorError("stage1 install/readback/commit receipt is not exact")
    return value


def _validate_restore_armed(
    admission: S19kProductionAdmission,
    authorization: S19kStage1Authorization,
    receipt: object,
) -> S19kStage1Receipt:
    value = _validate_stage1_common(admission, receipt, "restore", authorization)
    if (
        value.state != "stock_recovery_armed_no_reboot"
        or value.exit_code != 0
        or value.clear_for_flash_internal is not True
        or value.geometry_verified is not True
        or value.identity_verified is not True
        or value.safeoff_verified is not True
        or value.mutation_started is not True
        or value.writes_authorized is not True
        or value.install_commit_verified is not False
        or value.restore_required is not False
        or value.stock_recovery_armed is not True
        or value.recovery_flag_readback != sfi.S19K_AML_GEOMETRY.recovery_flag_first_boot
        or value.postboot_proof_required is not True
        or value.fixture_mutation_performed is not False
        or value.nand_erase_performed is not True
        or value.nand_write_performed is not True
        or value.rootfs_readback_mode != "none"
    ):
        raise S19kExecutorError("stock-recovery arm receipt is not exact")
    return value


def _scope_bound_terminal_receipt(
    admission: S19kProductionAdmission,
    receipt: object,
    mode: str,
) -> Optional[S19kStage1Receipt]:
    """Minimal safe discovery check used before deciding to mutate recovery.

    A refusal may occur before every evidence field is populated, so the full
    success validator is intentionally inappropriate here.  Scope, exact
    request hash, mode, schema, and terminality are still mandatory.
    """

    if not isinstance(receipt, S19kStage1Receipt):
        return None
    if (
        receipt.schema != STAGE1_RECEIPT_SCHEMA
        or receipt.mode != mode
        or receipt.scope_id != admission.scope_id
        or receipt.request_sha256 != _stage1_request_sha256(admission, mode)
        or receipt.terminal is not True
    ):
        return None
    return receipt


def execute_s19k_production_install(
    admission: S19kProductionAdmission,
    authorization: S19kExecutionAuthorization,
    stage1_authorization: S19kStage1Authorization,
    transport: S19kTargetTransport,
) -> S19kExecutionResult:
    """Execute one admitted install through an exact, injected transport.

    Both independent interlocks and the one-shot replay check run before
    ``transport.open``.  Once ``install`` is called, every failure (including
    ``BaseException``) is treated as possibly mutated and forces the target's
    audited restore mode. A successful install ends at a verified NAND commit
    without reboot; authenticated persistent postboot remains a separate gate.
    """

    _require_admission(admission)
    _validate_authorization(admission, authorization)
    _validate_stage1_authorization(admission, stage1_authorization)
    if transport.target_host != admission.target_host or (
        transport.host_key_sha256 != admission.target_host_key_sha256
    ):
        raise S19kExecutorError("transport endpoint is outside admitted scope")
    # Independent dual interlock.  No transport method may precede this block.
    if sfi.CLEAR_FOR_FLASH is not True:
        raise S19kExecutorError("Toolbox CLEAR_FOR_FLASH is false")
    if DCENTOS_MUTATION_CONTRACT.clear_for_flash is not True:
        raise S19kExecutorError("dcentos mutation-contract CLEAR_FOR_FLASH is false")
    if PRODUCTION_EXECUTION_READY is not True:
        raise S19kExecutorError("production execution blockers remain unresolved")
    _existing_claim_refuses(admission)
    if (
        _per_unit_staged_input_bytes(admission, stage1_authorization)
        > admission.target_staging_per_unit_inputs_budget_bytes
    ):
        raise S19kExecutorError("per-unit staged inputs exceed the signed 512 KiB budget")

    files, _persistent = _capsule_evidence(Path(admission.capsule_path))
    manifest = _capsule_manifest(files)
    if (
        _sha256(files[sfi.STAGE1_MEMBER]) != admission.stage1_sha256
        or _sha256(files[sfi.STAGE1_AUTHORIZER_MEMBER]) != admission.stage1_authorizer_sha256
        or _sha256(files[sfi.CANONICAL_ROOTFS_MEMBER]) != admission.rootfs_sha256
        or _custody_member_tuples(files) != admission.install_custody_members
        or _sha256(_canonical_json(manifest.get("install_custody")))
        != admission.install_custody_contract_sha256
        or _sha256(_canonical_json(manifest.get("target_staging_budget")))
        != admission.target_staging_budget_sha256
    ):
        raise S19kExecutorError("capsule members changed after offline admission")
    artifact_dir = Path(admission.artifact_dir)
    rootfs_path = _regular_file(Path(admission.capsule_path), "capsule transfer source")
    # The concrete transport extracts the admitted rootfs member from the
    # capsule path; fake transports can assert hashes without allocating a
    # second 40 MiB copy.  ``rootfs_path`` is never treated as raw rootfs.

    install_invoked = False
    custody_invoked = False
    custody_receipt: Optional[S19kInstallCustodyReceipt] = None
    authority_sha = ""
    try:
        _validate_connection(admission, transport.open(admission))
        custody_artifacts = {
            member: files[member] for member in sfi.INSTALL_CUSTODY_MEMBERS.values()
        }
        _validate_custody_stage(
            admission,
            transport.stage_custody(
                admission,
                custody_artifacts=custody_artifacts,
            ),
        )
        custody_invoked = True
        custody_receipt = _validate_install_custody(
            admission,
            transport.install_custody(admission),
        )
        _validate_transfer(
            admission,
            stage1_authorization,
            transport.transfer(
                admission,
                request=admission._request_bytes,
                stage1=files[sfi.STAGE1_MEMBER],
                stage1_authorizer=files[sfi.STAGE1_AUTHORIZER_MEMBER],
                custody_artifacts=custody_artifacts,
                rootfs_path=rootfs_path,
                stage1_authorization=stage1_authorization,
            ),
        )
        _validate_preflight(admission, stage1_authorization, transport.preflight(admission))
        _claim_path, authority_sha = _claim_authority(admission, stage1_authorization)
        install_invoked = True
        _validate_install(admission, stage1_authorization, transport.install(admission))
    except BaseException as exc:
        if not install_invoked:
            if custody_invoked:
                try:
                    restarted = transport.restart_stock_before_mutation(admission)
                    _validate_stock_restart(
                        admission,
                        restarted,
                        custody=custody_receipt,
                    )
                except BaseException as restart_exc:
                    raise S19kExecutorError(
                        "pre-mutation failure occurred after custody invocation and "
                        "typed stock restoration is unverified"
                    ) from restart_exc
                raise S19kExecutorError(
                    f"pre-mutation install failed ({exc}); exact stock restart is proven"
                ) from exc
            if isinstance(exc, S19kExecutorError):
                raise
            raise S19kExecutorError("pre-custody transport/admission failed") from exc
        discovered: Optional[S19kStage1Receipt] = None
        try:
            discovered = transport.discover(admission, "install")
        except BaseException:
            # Absence/unreadability after install launch is ambiguous and must
            # be treated as possibly mutated.
            discovered = None
        discovered = _scope_bound_terminal_receipt(admission, discovered, "install")
        if discovered is not None and discovered.mutation_started is False:
            try:
                restarted = transport.restart_stock_before_mutation(admission)
                _validate_stock_restart(
                    admission,
                    restarted,
                    custody=custody_receipt,
                )
            except BaseException as restart_exc:
                raise S19kExecutorError(
                    "stage1 install refused before mutation and typed stock "
                    "restoration is unverified"
                ) from restart_exc
            raise S19kExecutorError(
                "stage1 install refused before mutation; exact stock restart is proven"
            ) from exc
        try:
            armed = transport.restore_stock(admission, artifact_dir)
            _validate_restore_armed(admission, stage1_authorization, armed)
        except BaseException as restore_exc:
            raise S19kExecutorError(
                "install became possibly mutating and stock-recovery arming is unverified"
            ) from restore_exc
        raise S19kExecutorError(
            "install aborted after mutation began; stock recovery is armed but "
            "an external cold-boot stock witness is still required"
        ) from exc
    finally:
        try:
            transport.close()
        except BaseException:
            pass

    return S19kExecutionResult(
        scope_id=admission.scope_id,
        target_host=admission.target_host,
        capsule_sha256=admission.capsule_sha256,
        rootfs_sha256=admission.rootfs_sha256,
        target_identity_sha256=admission.target_identity_sha256,
        authority_claim_sha256=authority_sha,
    )


@dataclass(frozen=True)
class StrictSshConfig:
    """Strict SSH endpoint configuration; never trust-on-first-use."""

    host: str
    host_key_sha256: str
    known_hosts: str
    username: str = "root"
    password: Optional[str] = None
    private_key: Optional[str] = None
    port: int = 22
    connect_timeout_seconds: int = 15
    command_timeout_seconds: int = 120
    stage1_timeout_seconds: int = 900
    poll_interval_seconds: float = 1.0


class ParamikoS19kTargetTransport:
    """Strict-host-key SSH implementation of the audited stage1 protocol.

    Construction is inert.  ``open`` loads only the explicitly supplied
    known_hosts file, uses RejectPolicy (never TOFU), authenticates as root,
    and independently checks the raw host-key SHA-256 pin.  Stage1 receipt
    parsing is kept strict; an unapproved stage1 can never reach this class
    because capsule admission fails first.
    """

    def __init__(self, config: StrictSshConfig):
        self.config = config
        try:
            self._target_host = str(ipaddress.ip_address(config.host.strip()))
        except ValueError as exc:
            raise S19kExecutorError("SSH host must be one exact IP address") from exc
        self._host_key_sha256 = _require_sha256(config.host_key_sha256, "SSH host key")
        if config.username != "root":
            raise S19kExecutorError("S19k production transport authenticates only root")
        self._client: Any = None
        self._workdir = ""
        self._custody_dir = ""

    @property
    def target_host(self) -> str:
        return self._target_host

    @property
    def host_key_sha256(self) -> str:
        return self._host_key_sha256

    @staticmethod
    def _scope_marker(admission: S19kProductionAdmission) -> str:
        return (
            f"schema={EXECUTOR_SCHEMA}\n"
            f"scope_id={admission.scope_id}\n"
            f"capsule_sha256={admission.capsule_sha256}\n"
            f"target_identity_sha256={admission.target_identity_sha256}\n"
            f"target_identity_profile={admission.target_identity_profile}\n"
            f"target_host_key_sha256={admission.target_host_key_sha256}\n"
            f"custody_trial_dir={_custody_trial_dir(admission)}\n"
            f"custody_implementation_id={admission.install_custody_implementation_id}\n"
            f"custody_mode={sfi.INSTALL_CUSTODY_MODE}\n"
            f"custody_physical_safeoff_contract={sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT}\n"
        )

    def _scope_command(self, admission: S19kProductionAdmission, *, resume: bool) -> str:
        root = shlex.quote(TARGET_WORK_ROOT)
        workdir = shlex.quote(f"{TARGET_WORK_ROOT}/{admission.scope_id}")
        marker_path = shlex.quote(f"{TARGET_WORK_ROOT}/{admission.scope_id}/.executor-scope")
        marker = self._scope_marker(admission).rstrip("\n")
        quoted_marker = shlex.quote(marker)
        if resume:
            return (
                f"set -eu; r={root}; w={workdir}; m={marker_path}; "
                'test -d "$r"; test ! -L "$r"; '
                'test -d "$w"; test ! -L "$w"; '
                'test -f "$m"; test ! -L "$m"; '
                f'test "$(cat "$m")" = {quoted_marker}'
            )
        return (
            f"set -eu; r={root}; w={workdir}; m={marker_path}; "
            'test ! -L "$r"; '
            'if [ ! -e "$r" ]; then umask 077; mkdir "$r"; fi; '
            'test -d "$r"; test ! -L "$r"; '
            'test ! -e "$w"; test ! -L "$w"; '
            'umask 077; mkdir "$w"; '
            "set -C; "
            f"printf '%s\\n' {quoted_marker} >\"$m\"; "
            'chmod 0400 "$m"; test -f "$m"; test ! -L "$m"'
        )

    def _target_tmp_available_bytes(self) -> int:
        raw = (
            self._exec(
                "set -eu; "
                "n=$(df -Pk /tmp | awk 'NR > 1 && $4 ~ /^[0-9]+$/ { print $4; exit }'); "
                "case \"$n\" in ''|*[!0-9]*) exit 92;; esac; printf '%s\\n' \"$n\""
            )
            .decode("ascii")
            .strip()
        )
        if not raw.isdigit():
            raise S19kExecutorError("target df -Pk /tmp result is malformed")
        return int(raw) * 1024

    def _connect(
        self, admission: S19kProductionAdmission, *, resume: bool
    ) -> S19kConnectionReceipt:
        if self._client is not None:
            raise S19kExecutorError("SSH transport cannot be opened twice")
        known_hosts = _regular_file(Path(self.config.known_hosts), "known_hosts")
        private_key = None
        if self.config.private_key:
            private_key = _regular_file(Path(self.config.private_key), "SSH private key")
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover - core dependency guard
            raise S19kExecutorError("paramiko is required for S19k execution") from exc
        client = paramiko.SSHClient()
        client.load_host_keys(str(known_hosts))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(
                hostname=self._target_host,
                port=self.config.port,
                username="root",
                password=self.config.password,
                key_filename=str(private_key) if private_key else None,
                look_for_keys=False,
                allow_agent=False,
                timeout=self.config.connect_timeout_seconds,
                banner_timeout=self.config.connect_timeout_seconds,
                auth_timeout=self.config.connect_timeout_seconds,
            )
            ssh_transport = client.get_transport()
            remote_key = ssh_transport.get_remote_server_key() if ssh_transport else None
            observed = _sha256(remote_key.asbytes()) if remote_key is not None else ""
            if observed != self._host_key_sha256:
                raise S19kExecutorError("SSH host key differs from the execution pin")
        except BaseException:
            client.close()
            raise
        self._client = client
        self._workdir = f"{TARGET_WORK_ROOT}/{admission.scope_id}"
        self._custody_dir = _custody_trial_dir(admission)
        try:
            available_bytes = self._target_tmp_available_bytes()
            if not resume and available_bytes < admission.target_staging_required_tmp_free_bytes:
                raise S19kExecutorError(
                    "target /tmp lacks the signed coexistence budget and 8 MiB reserve"
                )
            self._exec(self._scope_command(admission, resume=resume))
        except BaseException:
            self.close()
            raise
        return S19kConnectionReceipt(
            target_host=self._target_host,
            host_key_sha256=self._host_key_sha256,
            authenticated_user="root",
            target_tmp_available_bytes=available_bytes,
            target_staging_required_tmp_free_bytes=(
                admission.target_staging_required_tmp_free_bytes
            ),
            target_staging_capacity_verified=(
                available_bytes >= admission.target_staging_required_tmp_free_bytes
            ),
        )

    def open(self, admission: S19kProductionAdmission) -> S19kConnectionReceipt:
        """Create a fresh scope directory; existing/symlink scopes refuse."""

        return self._connect(admission, resume=False)

    def _exec(self, command: str, *, timeout: Optional[int] = None) -> bytes:
        if self._client is None:
            raise S19kExecutorError("SSH transport is not open")
        command_timeout = timeout or self.config.command_timeout_seconds
        ssh_transport = self._client.get_transport()
        if ssh_transport is None or not ssh_transport.is_active():
            raise S19kExecutorError("SSH transport is not active")
        channel = ssh_transport.open_session(timeout=command_timeout)
        output = bytearray()
        error = bytearray()
        deadline = time.monotonic() + command_timeout
        try:
            channel.exec_command(command)
            while True:
                while channel.recv_ready():
                    output.extend(channel.recv(65536))
                    if len(output) > 2 * 1024 * 1024:
                        raise S19kExecutorError("target command stdout exceeds executor bounds")
                while channel.recv_stderr_ready():
                    error.extend(channel.recv_stderr(65536))
                    if len(error) > 256 * 1024:
                        raise S19kExecutorError("target command stderr exceeds executor bounds")
                if (
                    channel.exit_status_ready()
                    and not channel.recv_ready()
                    and not channel.recv_stderr_ready()
                ):
                    break
                if time.monotonic() >= deadline:
                    raise S19kExecutorError("target command timed out")
                time.sleep(0.01)
            status = channel.recv_exit_status()
        finally:
            channel.close()
        if status != 0:
            raise S19kExecutorError(
                f"target command failed with exit {status}: "
                + bytes(error).decode("utf-8", "replace")[:500]
            )
        return bytes(output)

    def _upload_bytes(self, remote_name: str, data: bytes, *, mode: int = 0o600) -> None:
        remote = f"{self._workdir}/{remote_name}"
        self._upload_remote(remote, data, mode=mode)

    def _upload_remote(self, remote: str, data: bytes, *, mode: int = 0o600) -> None:
        if self._client is None:
            raise S19kExecutorError("SSH transport is not open")
        temporary = remote + ".upload"
        try:
            sftp = self._client.open_sftp()
            try:
                with sftp.file(temporary, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                sftp.chmod(temporary, mode)
            finally:
                sftp.close()
            self._exec(
                f"set -eu; t={shlex.quote(temporary)}; p={shlex.quote(remote)}; "
                'test -f "$t"; test ! -L "$t"; '
                'test ! -e "$p"; test ! -L "$p"; '
                'mv "$t" "$p"; '
                f'chmod {mode:04o} "$p"; test -f "$p"; test ! -L "$p"'
            )
        except BaseException as exc:
            raise S19kExecutorError("strict SFTP transfer failed") from exc

    def _upload_rootfs_from_capsule(self, capsule: Path) -> None:
        files, _persistent = _capsule_evidence(capsule)
        self._upload_bytes("dcent-rootfs.img", files[sfi.CANONICAL_ROOTFS_MEMBER])

    def _remote_measure(self, name: str) -> tuple[str, int]:
        remote = f"{self._workdir}/{name}"
        return self._measure_remote_path(remote)

    def _measure_remote_path(self, remote: str) -> tuple[str, int]:
        command = (
            f"set -eu; p={shlex.quote(remote)}; "
            "if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum \"$p\" | awk '{print $1}'); "
            "elif command -v shasum >/dev/null 2>&1; then h=$(shasum -a 256 \"$p\" | awk '{print $1}'); "
            'else exit 91; fi; n=$(wc -c < "$p" | tr -d \' \\t\\r\\n\'); printf \'%s %s\\n\' "$h" "$n"'
        )
        parts = self._exec(command).decode("ascii").strip().split()
        if len(parts) != 2:
            raise S19kExecutorError("remote file measurement is malformed")
        return _require_sha256(parts[0], "remote file hash"), int(parts[1])

    def stage_custody(
        self,
        admission: S19kProductionAdmission,
        *,
        custody_artifacts: Mapping[str, bytes],
    ) -> S19kCustodyStageReceipt:
        observed = tuple(
            (member, _sha256(data), len(data))
            for member, data in sorted(custody_artifacts.items())
        )
        if observed != admission.install_custody_members:
            raise S19kExecutorError("install-custody members changed before staging")
        trial = shlex.quote(self._custody_dir)
        self._exec(
            f"set -eu; d={trial}; test ! -e \"$d\"; test ! -L \"$d\"; "
            'umask 077; mkdir "$d"; chmod 0700 "$d"; '
            'test -d "$d"; test ! -L "$d"; '
            'set -- $(ls -ldn "$d"); test "$1:$3:$4" = "drwx------:0:0"'
        )
        executable_roles = {
            "safeoff_dcentrald",
            "safeoff_runner",
            "safeoff_custody_observer",
            "stock_restart_helper",
        }
        for role, member in sfi.INSTALL_CUSTODY_MEMBERS.items():
            self._upload_remote(
                f"{self._custody_dir}/{Path(member).name}",
                custody_artifacts[member],
                mode=0o500 if role in executable_roles else 0o400,
            )
        measured = tuple(
            (
                member,
                *self._measure_remote_path(
                    f"{self._custody_dir}/{Path(member).name}"
                ),
            )
            for member in sorted(sfi.INSTALL_CUSTODY_MEMBERS.values())
        )
        return S19kCustodyStageReceipt(
            scope_id=admission.scope_id,
            trial_dir=self._custody_dir,
            mode=sfi.INSTALL_CUSTODY_MODE,
            physical_safeoff_contract=sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
            install_custody_members=measured,
        )

    def _custody_runner_argv(
        self, admission: S19kProductionAdmission, mode: str
    ) -> list[str]:
        if mode not in {"run", "restore"}:
            raise S19kExecutorError("custody runner mode is not exact")
        identities = {
            role: _custody_member_identity(admission, role)
            for role in sfi.INSTALL_CUSTODY_MEMBERS
        }
        return [
            f"{self._custody_dir}/run_trial",
            mode,
            self._custody_dir,
            "am3-s19k",
            sfi.INSTALL_CUSTODY_MODE if mode == "run" else "recovery",
            identities["safeoff_dcentrald"][1],
            str(identities["safeoff_dcentrald"][2]),
            identities["safeoff_config"][1],
            str(identities["safeoff_config"][2]),
            identities["safeoff_runner"][1],
            str(identities["safeoff_runner"][2]),
            identities["safeoff_custody_observer"][1],
            str(identities["safeoff_custody_observer"][2]),
            identities["stock_restart_helper"][1],
            str(identities["stock_restart_helper"][2]),
        ]

    @staticmethod
    def _quoted_argv(argv: list[str]) -> str:
        return " ".join(shlex.quote(value) for value in argv)

    def _exec_status_argv(self, argv: list[str], *, timeout: int) -> int:
        marker = "__DCENT_TOOLBOX_STATUS__="
        raw = self._exec(
            "set +e; "
            + self._quoted_argv(argv)
            + f"; s=$?; printf '\\n{marker}%s\\n' \"$s\"; exit 0",
            timeout=timeout,
        )
        lines = raw.decode("utf-8", "replace").splitlines()
        status_lines = [line for line in lines if line.startswith(marker)]
        if len(status_lines) != 1 or not status_lines[0][len(marker) :].isdigit():
            raise S19kExecutorError("target custody command status is indeterminate")
        return int(status_lines[0][len(marker) :])

    def _read_custody_file(self, name: str, *, required: bool = True) -> bytes:
        if not name or "/" in name or name in {".", ".."}:
            raise S19kExecutorError("custody receipt basename is unsafe")
        path = shlex.quote(f"{self._custody_dir}/{name}")
        raw = self._exec(
            f"set -eu; p={path}; "
            'if [ -e "$p" ] || [ -L "$p" ]; then '
            'test -f "$p"; test ! -L "$p"; cat "$p"; '
            "fi"
        )
        if required and not raw:
            raise S19kExecutorError(f"target custody receipt is missing: {name}")
        return raw

    def _read_custody_kv(
        self, name: str, *, exact_keys: Optional[tuple[str, ...]] = None
    ) -> dict[str, str]:
        raw = self._read_custody_file(name)
        try:
            text_value = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise S19kExecutorError(f"target custody receipt is not ASCII: {name}") from exc
        if not text_value.endswith("\n"):
            raise S19kExecutorError(f"target custody receipt lacks final newline: {name}")
        values: dict[str, str] = {}
        observed_keys: list[str] = []
        for line in text_value.splitlines():
            if not line or "=" not in line:
                raise S19kExecutorError(f"target custody receipt line is malformed: {name}")
            key, value = line.split("=", 1)
            if not key or key in values:
                raise S19kExecutorError(f"target custody receipt key repeats: {name}")
            observed_keys.append(key)
            values[key] = value
        if exact_keys is not None and tuple(observed_keys) != exact_keys:
            raise S19kExecutorError(f"target custody receipt key order is not exact: {name}")
        return values

    def install_custody(
        self, admission: S19kProductionAdmission
    ) -> S19kInstallCustodyReceipt:
        status = self._exec_status_argv(
            self._custody_runner_argv(admission, "run"),
            timeout=self.config.stage1_timeout_seconds,
        )
        if status != 0:
            raise S19kExecutorError(
                f"install-custody runner refused with exit {status}; exact recovery required"
            )
        transcript = self._read_custody_kv(
            CUSTODY_TRANSCRIPT_NAME,
            exact_keys=INSTALL_CUSTODY_TRANSCRIPT_KEYS,
        )
        trial = self._custody_dir
        expected_values = {
            "schema": sfi.INSTALL_CUSTODY_TRANSCRIPT_SCHEMA,
            "deploy_mode": sfi.INSTALL_CUSTODY_MODE,
            "transcript_mode": "0600",
            "transcript_uid": "0",
            "transcript_gid": "0",
            "source_runtime_active_schema": "dcentos.s19k-tmp-runtime/v5",
            "source_runtime_active_path": f"{trial}/runtime_active_pre_safeoff",
            "pending_runtime_schema": sfi.INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA,
            "pending_runtime_path": f"{trial}/{CUSTODY_PENDING_NAME}",
            "terminal_handoff_receipt_schema": sfi.INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA,
            "terminal_handoff_receipt_path": f"{trial}/{CUSTODY_TERMINAL_NAME}",
            "safeoff_receipt_schema": sfi.INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA,
            "safeoff_receipt_path": f"{trial}/{CUSTODY_SAFEOFF_NAME}",
            "startup_c1_schema": "dcentos.s19k-startup-c1-child-identity/v1",
            "startup_c1_path": f"{trial}/runtime_startup_c1_child_identity",
            "startup_j1_schema": "dcentos.s19k-startup-j1-daemon-blocked/v1",
            "startup_j1_path": f"{trial}/runtime_startup_j1_daemon_blocked",
            "startup_j2_schema": "dcentos.s19k-startup-j2-child-bound/v1",
            "startup_j2_path": f"{trial}/runtime_startup_j2_child_bound",
            "startup_release_schema": "dcentos.s19k-startup-release/v1",
            "startup_release_path": f"{trial}/runtime_startup_release",
            "child_environment_count": "10",
            "live_identity_schema": "dcentos.s19k-braiins-live-identity/v2",
            "live_identity_profile": admission.target_identity_profile,
            "wrapper_exit_status": "0",
            "success_marker_count": "1",
            "pool_connection_count": "0",
            "stratum_start_count": "0",
            "uart_open_count": "0",
            "full_frame_count": "0",
            "bounded_tx_count": "0",
            "dispatch_admitted_count": "0",
            "asic_work_count": "0",
            "reset_work_count": "0",
            "mining_config": "disabled-and-route-free",
            "uart_contract": "not-opened",
            "asic_contract": "not-touched",
            "reset_contract": sfi.INSTALL_CUSTODY_RESET_CONTRACT,
            "persistent_mutation": "false",
            "publication": "no-clobber-hard-link-after-fsync",
        }
        identities = {
            role: _custody_member_identity(admission, role)
            for role in sfi.INSTALL_CUSTODY_MEMBERS
        }
        expected_values.update(
            {
                "binary_sha256": identities["safeoff_dcentrald"][1],
                "binary_bytes": str(identities["safeoff_dcentrald"][2]),
                "config_sha256": identities["safeoff_config"][1],
                "config_bytes": str(identities["safeoff_config"][2]),
                "runner_sha256": identities["safeoff_runner"][1],
                "runner_bytes": str(identities["safeoff_runner"][2]),
                "custody_observer_sha256": identities["safeoff_custody_observer"][1],
                "custody_observer_bytes": str(identities["safeoff_custody_observer"][2]),
                "stock_restart_helper_sha256": identities["stock_restart_helper"][1],
                "stock_restart_helper_bytes": str(identities["stock_restart_helper"][2]),
            }
        )
        for key, expected in expected_values.items():
            if transcript.get(key) != expected:
                raise S19kExecutorError(f"install-custody transcript {key} is not exact")
        transcript_path = transcript.get("transcript_path", "")
        if not transcript_path.startswith(f"{trial}/.startup_daemon_transcript.") or "/" in (
            transcript_path[len(trial) + 1 :]
        ):
            raise S19kExecutorError("install-custody daemon transcript path is not scope-local")
        for key in (
            "transcript_sha256",
            "source_runtime_active_sha256",
            "pending_runtime_sha256",
            "terminal_handoff_receipt_sha256",
            "safeoff_receipt_sha256",
            "startup_c1_sha256",
            "startup_j1_sha256",
            "startup_j2_sha256",
            "startup_release_sha256",
            "child_cmdline_sha256",
            "child_environment_sha256",
            "live_identity_sha256",
            "live_identity_model_sha256",
        ):
            _require_sha256(transcript.get(key), f"install-custody transcript {key}")
        for key in (
            "transcript_mnt_id",
            "transcript_inode",
            "transcript_bytes",
            "source_runtime_active_bytes",
            "pending_runtime_bytes",
            "terminal_handoff_receipt_bytes",
            "safeoff_receipt_bytes",
            "startup_c1_bytes",
            "startup_j1_bytes",
            "startup_j2_bytes",
            "startup_release_bytes",
            "child_cmdline_bytes",
            "child_environment_bytes",
        ):
            value = transcript.get(key, "")
            if not value.isdigit() or int(value) <= 0:
                raise S19kExecutorError(f"install-custody transcript {key} is invalid")

        pending = self._read_custody_kv(CUSTODY_PENDING_NAME)
        terminal = self._read_custody_kv(CUSTODY_TERMINAL_NAME)
        safeoff_raw = self._read_custody_file(CUSTODY_SAFEOFF_NAME)
        if pending.get("schema") != sfi.INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA:
            raise S19kExecutorError("install-custody pending schema is not exact")
        if (
            terminal.get("schema") != sfi.INSTALL_CUSTODY_TERMINAL_RECEIPT_SCHEMA
            or terminal.get("disposition") != "install-custody-terminal-safeoff"
            or terminal.get("resets") != sfi.INSTALL_CUSTODY_RESET_CONTRACT
            or terminal.get("psu") != "437:1"
        ):
            raise S19kExecutorError("install-custody terminal physical receipt is not exact")
        try:
            safeoff_text = safeoff_raw.decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise S19kExecutorError("install-custody SafeOff receipt is not ASCII") from exc
        safeoff_tokens = safeoff_text.split()
        required_safeoff_tokens = {
            f"schema={sfi.INSTALL_CUSTODY_SAFEOFF_RECEIPT_SCHEMA}",
            f"resets={sfi.INSTALL_CUSTODY_RESET_CONTRACT}",
            "psu=437:1",
        }
        if (
            not safeoff_tokens
            or safeoff_tokens[0] != "DCENT_S19K_INSTALL_CUSTODY_SAFEOFF_RECEIPT"
            or not required_safeoff_tokens.issubset(set(safeoff_tokens[1:]))
        ):
            raise S19kExecutorError("install-custody checked SafeOff receipt is not exact")

        transcript_measure = self._measure_remote_path(
            f"{trial}/{CUSTODY_TRANSCRIPT_NAME}"
        )
        pending_measure = self._measure_remote_path(f"{trial}/{CUSTODY_PENDING_NAME}")
        terminal_measure = self._measure_remote_path(f"{trial}/{CUSTODY_TERMINAL_NAME}")
        safeoff_measure = self._measure_remote_path(f"{trial}/{CUSTODY_SAFEOFF_NAME}")
        for prefix, measured in (
            ("pending_runtime", pending_measure),
            ("terminal_handoff_receipt", terminal_measure),
            ("safeoff_receipt", safeoff_measure),
        ):
            if transcript.get(prefix + "_sha256") != measured[0] or transcript.get(
                prefix + "_bytes"
            ) != str(measured[1]):
                raise S19kExecutorError(f"install-custody {prefix} binding drifted")
        return S19kInstallCustodyReceipt(
            scope_id=admission.scope_id,
            trial_dir=trial,
            schema=transcript["schema"],
            deploy_mode=transcript["deploy_mode"],
            physical_safeoff_contract=sfi.INSTALL_CUSTODY_PHYSICAL_SAFEOFF_CONTRACT,
            reset_contract=transcript["reset_contract"],
            transcript_sha256=transcript_measure[0],
            transcript_bytes=transcript_measure[1],
            pending_sha256=pending_measure[0],
            pending_bytes=pending_measure[1],
            terminal_sha256=terminal_measure[0],
            terminal_bytes=terminal_measure[1],
            safeoff_sha256=safeoff_measure[0],
            safeoff_bytes=safeoff_measure[1],
            live_identity_profile=transcript["live_identity_profile"],
            wrapper_exit_status=int(transcript["wrapper_exit_status"]),
            success_marker_count=int(transcript["success_marker_count"]),
            pool_connection_count=int(transcript["pool_connection_count"]),
            stratum_start_count=int(transcript["stratum_start_count"]),
            uart_open_count=int(transcript["uart_open_count"]),
            asic_work_count=int(transcript["asic_work_count"]),
            reset_work_count=int(transcript["reset_work_count"]),
            persistent_mutation=transcript["persistent_mutation"] == "true",
        )

    def restart_stock_before_mutation(
        self, admission: S19kProductionAdmission
    ) -> S19kStockRestartReceipt:
        pending_raw = self._read_custody_file(CUSTODY_PENDING_NAME, required=False)
        if not pending_raw:
            # Complete/retire any exact pre-terminal Track-1 cutpoint first.
            # A non-zero restore status is expected when it reaches a typed
            # stock-restart-pending suffix.
            self._exec_status_argv(
                self._custody_runner_argv(admission, "restore"),
                timeout=self.config.stage1_timeout_seconds,
            )
            pending_raw = self._read_custody_file(CUSTODY_PENDING_NAME, required=False)
        if not pending_raw:
            raise S19kExecutorError(
                "custody recovery produced no typed stock-restart-pending record"
            )
        pending = self._read_custody_kv(CUSTODY_PENDING_NAME)
        if pending.get("schema") != sfi.INSTALL_CUSTODY_PENDING_RECEIPT_SCHEMA:
            raise S19kExecutorError("custody recovery pending schema is not exact")
        pending_sha, pending_bytes = self._measure_remote_path(
            f"{self._custody_dir}/{CUSTODY_PENDING_NAME}"
        )
        helper = _custody_member_identity(admission, "stock_restart_helper")
        helper_argv = [
            f"{self._custody_dir}/stock_restart_helper",
            "start",
            self._custody_dir,
            pending_sha,
            str(pending_bytes),
            helper[1],
            str(helper[2]),
            "START_STOCK_FROM_TERMINAL_SAFEOFF",
        ]
        status = self._exec_status_argv(
            helper_argv,
            timeout=self.config.stage1_timeout_seconds,
        )
        if status != 0:
            raise S19kExecutorError(f"stock-restart helper refused with exit {status}")
        complete = self._read_custody_kv(CUSTODY_RESTART_COMPLETE_NAME)
        expected = {
            "schema": "dcentos.s19k-stock-restart-complete/v4",
            "disposition": "stock-restart-proven",
            "pending_sha256": pending_sha,
            "pending_bytes": str(pending_bytes),
            "helper_sha256": helper[1],
            "helper_bytes": str(helper[2]),
            "dcent_direct_hardware_or_flash_writer": "false",
            "next_authority": "terminal-finalizer-only",
        }
        for key, value in expected.items():
            if complete.get(key) != value:
                raise S19kExecutorError(f"stock-restart receipt {key} is not exact")
        return S19kStockRestartReceipt(
            scope_id=admission.scope_id,
            trial_dir=self._custody_dir,
            schema=complete["schema"],
            disposition=complete["disposition"],
            pending_sha256=complete["pending_sha256"],
            pending_bytes=int(complete["pending_bytes"]),
            helper_sha256=complete["helper_sha256"],
            helper_bytes=int(complete["helper_bytes"]),
            dcent_direct_hardware_or_flash_writer=(
                complete["dcent_direct_hardware_or_flash_writer"] == "true"
            ),
            next_authority=complete["next_authority"],
        )

    def transfer(
        self,
        admission: S19kProductionAdmission,
        *,
        request: bytes,
        stage1: bytes,
        stage1_authorizer: bytes,
        custody_artifacts: Mapping[str, bytes],
        rootfs_path: Path,
        stage1_authorization: S19kStage1Authorization,
    ) -> S19kTransferReceipt:
        _validate_stage1_authorization(admission, stage1_authorization)
        requests = {
            mode: _stage1_request_bytes(admission, mode)
            for mode in ("preflight", "install", "restore")
        }
        if request != requests["preflight"]:
            raise S19kExecutorError("preflight request bytes changed after admission")
        if (
            _sha256(stage1_authorizer) != admission.stage1_authorizer_sha256
            or len(stage1_authorizer) != admission.stage1_authorizer_bytes
        ):
            raise S19kExecutorError("stage1 authorizer changed after admission")
        observed_custody = tuple(
            (member, _sha256(data), len(data)) for member, data in sorted(custody_artifacts.items())
        )
        if observed_custody != admission.install_custody_members:
            raise S19kExecutorError("install-custody members changed after admission")
        coexisting = (
            admission.rootfs_bytes
            + len(stage1)
            + len(stage1_authorizer)
            + sum(item[2] for item in observed_custody)
        )
        if coexisting != admission.target_staging_coexisting_capsule_member_bytes:
            raise S19kExecutorError("signed capsule coexistence byte sum changed")
        remaining_required = (
            admission.target_staging_required_tmp_free_bytes
            - sum(item[2] for item in observed_custody)
        )
        if self._target_tmp_available_bytes() < remaining_required:
            raise S19kExecutorError(
                "target /tmp lacks the signed post-custody remaining-space budget"
            )
        per_unit_bytes = _per_unit_staged_input_bytes(admission, stage1_authorization)
        if per_unit_bytes > admission.target_staging_per_unit_inputs_budget_bytes:
            raise S19kExecutorError("per-unit staged inputs exceed the signed 512 KiB budget")
        signatures = {
            "preflight": stage1_authorization.preflight_signature,
            "install": stage1_authorization.install_signature,
            "restore": stage1_authorization.restore_signature,
        }
        # Pre-stage every recovery input and every signed mode request before
        # install begins. Recovery never depends on another host upload after
        # the first potentially mutating operation.
        for mode in ("preflight", "install", "restore"):
            name = f"request-{mode}.json"
            self._upload_bytes(name, requests[mode])
            self._upload_bytes(name + ".sig", signatures[mode])
        self._upload_bytes("stage1.sh", stage1)
        self._upload_bytes(
            TARGET_STAGE1_AUTHORIZER_NAME,
            stage1_authorizer,
            mode=0o500,
        )
        self._upload_rootfs_from_capsule(rootfs_path)
        artifact_dir = Path(admission.artifact_dir)
        original_flag = _regular_file(
            artifact_dir / RECOVERY_FLAG_ERASEBLOCK_NAME,
            RECOVERY_FLAG_ERASEBLOCK_NAME,
        ).read_bytes()
        install_candidate = (
            bytes((sfi.S19K_AML_GEOMETRY.recovery_flag_installed,)) + original_flag[1:]
        )
        if (
            _sha256(original_flag) != admission.recovery_flag_eraseblock_sha256
            or _sha256(install_candidate) != admission.recovery_flag_install_candidate_sha256
        ):
            raise S19kExecutorError("recovery flag transfer bytes changed after admission")
        self._upload_bytes(RECOVERY_FLAG_ERASEBLOCK_NAME, original_flag)
        self._upload_bytes(RECOVERY_FLAG_INSTALL_CANDIDATE_NAME, install_candidate)
        self._upload_bytes(
            RECOVERY_RECEIPT_NAME,
            _regular_file(artifact_dir / RECOVERY_RECEIPT_NAME, RECOVERY_RECEIPT_NAME).read_bytes(),
        )
        measured_requests = {
            mode: self._remote_measure(f"request-{mode}.json")[0]
            for mode in ("preflight", "install", "restore")
        }
        measured_signatures = {
            mode: self._remote_measure(f"request-{mode}.json.sig")[0]
            for mode in ("preflight", "install", "restore")
        }
        stage_hash, stage_bytes = self._remote_measure("stage1.sh")
        authorizer_hash, authorizer_bytes = self._remote_measure(TARGET_STAGE1_AUTHORIZER_NAME)
        rootfs_hash, rootfs_bytes = self._remote_measure("dcent-rootfs.img")
        recovery_hash, _recovery_bytes = self._remote_measure(RECOVERY_RECEIPT_NAME)
        flag_hash, _flag_bytes = self._remote_measure(RECOVERY_FLAG_ERASEBLOCK_NAME)
        candidate_hash, _candidate_bytes = self._remote_measure(
            RECOVERY_FLAG_INSTALL_CANDIDATE_NAME
        )
        custody_measurements = tuple(
            (
                member,
                *self._measure_remote_path(
                    f"{self._custody_dir}/{Path(member).name}"
                ),
            )
            for member in sorted(sfi.INSTALL_CUSTODY_MEMBERS.values())
        )
        return S19kTransferReceipt(
            scope_id=admission.scope_id,
            request_sha256=measured_requests["preflight"],
            install_request_sha256=measured_requests["install"],
            restore_request_sha256=measured_requests["restore"],
            preflight_signature_sha256=measured_signatures["preflight"],
            install_signature_sha256=measured_signatures["install"],
            restore_signature_sha256=measured_signatures["restore"],
            stage1_sha256=stage_hash,
            stage1_bytes=stage_bytes,
            stage1_authorizer_sha256=authorizer_hash,
            stage1_authorizer_bytes=authorizer_bytes,
            rootfs_sha256=rootfs_hash,
            rootfs_bytes=rootfs_bytes,
            stock_recovery_receipt_sha256=recovery_hash,
            recovery_flag_eraseblock_sha256=flag_hash,
            recovery_flag_install_candidate_sha256=candidate_hash,
            install_custody_members=custody_measurements,
            per_unit_staged_input_bytes=per_unit_bytes,
            per_unit_inputs_budget_bytes=(admission.target_staging_per_unit_inputs_budget_bytes),
        )

    def _receipt_from_bytes(self, raw: bytes, mode: str) -> S19kStage1Receipt:
        try:
            value = json.loads(raw.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise S19kExecutorError(f"stage1 {mode} did not emit exact JSON") from exc
        if not isinstance(value, dict) or raw != _canonical_json(value):
            raise S19kExecutorError(f"stage1 {mode} receipt is not canonical JSON")
        return self._typed(S19kStage1Receipt, value)  # type: ignore[return-value]

    @staticmethod
    def _typed(receipt_type: type, value: Mapping[str, object]) -> object:
        try:
            if set(value) != set(receipt_type.__dataclass_fields__):
                raise TypeError("receipt key set is not exact")
            return receipt_type(**value)
        except (TypeError, ValueError) as exc:
            raise S19kExecutorError("target receipt shape is not exact") from exc

    def _read_receipt(self, mode: str) -> Optional[S19kStage1Receipt]:
        if mode not in {"preflight", "install", "restore"}:
            raise S19kExecutorError("stage1 discovery mode is not exact")
        receipt = f"{self._workdir}/stage1-{mode}-receipt.json"
        quoted = shlex.quote(receipt)
        raw = self._exec(f"if [ -f {quoted} ] && [ ! -L {quoted} ]; then cat {quoted}; fi")
        if not raw:
            return None
        return self._receipt_from_bytes(raw, mode)

    def _reconnect(self, admission: S19kProductionAdmission, deadline: float) -> None:
        self.close()
        last_error: Optional[BaseException] = None
        while time.monotonic() < deadline:
            try:
                self._connect(admission, resume=True)
                return
            except BaseException as exc:
                last_error = exc
                time.sleep(max(0.05, self.config.poll_interval_seconds))
        raise S19kExecutorError(
            "stage1 SSH reconnect failed against the original host-key pin"
        ) from last_error

    def _launch_and_poll(self, admission: S19kProductionAdmission, mode: str) -> S19kStage1Receipt:
        if mode not in {"preflight", "install", "restore"}:
            raise S19kExecutorError("stage1 launch mode is not exact")
        existing = self._read_receipt(mode)
        if existing is not None:
            return existing
        request_name = f"request-{mode}.json"
        stdout_name = f"stage1-{mode}.stdout"
        pid_name = f"stage1-{mode}.pid"
        command = (
            f"cd {shlex.quote(self._workdir)} && set -eu; "
            f"test -f {shlex.quote(request_name)}; "
            f"test -f {shlex.quote(request_name + '.sig')}; "
            f"test -f ./{TARGET_STAGE1_AUTHORIZER_NAME}; "
            f"test ! -L ./{TARGET_STAGE1_AUTHORIZER_NAME}; "
            f"test -x ./{TARGET_STAGE1_AUTHORIZER_NAME}; "
            f"nohup /bin/sh ./stage1.sh --request ./{request_name} --mode {mode} "
            f"</dev/null >./{stdout_name} 2>>./stage1-launch.log & "
            f'p=$!; t=./.{pid_name}.tmp.$$; printf \'%s\\n\' "$p" >"$t"; '
            f'mv "$t" ./{pid_name}; printf \'%s\\n\' "$p"'
        )
        launched = self._exec(command).decode("ascii").strip()
        if not launched.isdigit() or int(launched) <= 1:
            raise S19kExecutorError("stage1 nohup launcher did not return a PID")
        deadline = time.monotonic() + self.config.stage1_timeout_seconds
        while time.monotonic() < deadline:
            try:
                receipt = self._read_receipt(mode)
                if receipt is not None:
                    return receipt
            except BaseException:
                self._reconnect(admission, deadline)
            time.sleep(max(0.05, self.config.poll_interval_seconds))
        # One final reconnect/discovery prevents a timeout race from causing a
        # blind restore while a terminal receipt was already durable.
        try:
            self._reconnect(admission, deadline + self.config.connect_timeout_seconds)
            receipt = self._read_receipt(mode)
            if receipt is not None:
                return receipt
        except BaseException:
            pass
        raise S19kExecutorError(f"stage1 {mode} terminal receipt is indeterminate")

    def preflight(self, admission: S19kProductionAdmission) -> S19kStage1Receipt:
        return self._launch_and_poll(admission, "preflight")

    def install(self, admission: S19kProductionAdmission) -> S19kStage1Receipt:
        return self._launch_and_poll(admission, "install")

    def discover(
        self, admission: S19kProductionAdmission, mode: str
    ) -> Optional[S19kStage1Receipt]:
        deadline = time.monotonic() + self.config.connect_timeout_seconds
        try:
            return self._read_receipt(mode)
        except BaseException:
            self._reconnect(admission, deadline)
            return self._read_receipt(mode)

    def restore_stock(
        self, admission: S19kProductionAdmission, artifact_dir: Path
    ) -> S19kStage1Receipt:
        # The online rollback rail is the exact pre-staged 128 KiB flag
        # eraseblock (0x02 + all-FF tail). Reboot into stock and the independent
        # identity/SafeOff witness are deliberately outside this invocation.
        # The 153 MiB full-mtd5 dump
        # remains the off-target physical rescue rail and is never copied to a
        # RAM-backed /tmp directory.
        return self._launch_and_poll(admission, "restore")

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
        self._workdir = ""
        self._custody_dir = ""
