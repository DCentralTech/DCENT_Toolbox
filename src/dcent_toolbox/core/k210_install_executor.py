# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed A1246 K210 install-executor core.

This module owns the route-neutral ordering and admission boundary for the
future ``w3-executor`` lane.  It deliberately contains no network, serial,
USB, programmer, JTAG, ISP, GPIO, flash, or replacement-controller adapter.
Execution is possible only when a caller supplies a separately reviewed
route-specific adapter, an exact operator authorization, immutable artifact
bytes, and a fresh admission produced by the canonical gauntlet subprocess.

The gauntlet admission uses the eleven preinstall bundles through signed
exact-scope release preauthorization.  The witnessed release capstone is a
post-install result and therefore cannot be a precondition for the install it
records.  A successful executor result remains release-pending and grants no
generic future authority.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Mapping, Protocol, Union


class K210ExecutorError(RuntimeError):
    """Fail-closed executor refusal or verified-abort result."""


ROUTES: Final = (
    "native_aes0_flash",
    "rom_isp_sram_bootstrap",
    "jtag_sram_bootstrap",
    "clean_replacement_controller",
)
SUPPORTED_MODELS: Final = ("a1246", "a1246n")
MAX_ARTIFACT_BYTES: Final = 128 * 1024 * 1024
REQUIRED_QUALIFIED_GATES: Final = (
    "exact_model_identity",
    "stock_restore",
    "boot_policy",
    "replacement_firmware",
    "asic_control",
    "thermal_power_safety",
    "rollback_recovery",
    "bench_mining",
    "endurance_faults",
)
EXPECTED_GATE_ORDER: Final = REQUIRED_QUALIFIED_GATES + ("release_authority",)
PREINSTALL_BUNDLE_FLAGS: Final = {
    "discovery": "--discovery-bundle",
    "fixture": "--fixture-bundle",
    "capture": "--capture-bundle",
    "recovery": "--recovery-bundle",
    "boot_policy": "--boot-policy-bundle",
    "route_replacement": "--replacement-bundle",
    "route_rollback": "--rollback-bundle",
    "first_light": "--first-light-bundle",
    "bench": "--bench-bundle",
    "endurance": "--endurance-bundle",
    "release_preauthorization": "--release-preauthorization-bundle",
}
_ADMISSION_SEAL = object()


@dataclass(frozen=True)
class K210ExecutorAdmission:
    """In-memory capability emitted only after canonical gauntlet replay."""

    model: str
    unit_fingerprint_sha256: str
    selected_route: str
    installed_artifact_sha256: str
    preauthorization_id: str
    release_scope_sha256: str
    gauntlet_verification_sha256: str
    release_capstone_required: bool = True
    generic_future_authority_granted: bool = False
    _seal: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class K210ExecutionAuthorization:
    """Exact operator authority for one admitted unit, route, and artifact."""

    model: str
    unit_fingerprint_sha256: str
    selected_route: str
    installed_artifact_sha256: str
    preauthorization_id: str
    release_scope_sha256: str
    allow_exact_install: bool
    acknowledge_recovery_first: bool
    acknowledge_independent_cutoff_and_cooling: bool
    confirmation_token: str


@dataclass(frozen=True)
class K210AdapterPreflight:
    """Read-only route-adapter state observed immediately before deployment."""

    model: str
    unit_fingerprint_sha256: str
    selected_route: str
    stock_restore_ready: bool
    independent_cutoff_ready: bool
    cooling_custody_ready: bool
    hash_power_off: bool


@dataclass(frozen=True)
class K210RestoreResult:
    """Independent stock restoration postcondition after an aborted install."""

    stock_bytes_restored: bool
    full_readback_verified: bool
    cold_boot_identity_verified: bool


@dataclass(frozen=True)
class K210ExecutionResult:
    """Truth-scoped result; still requires the witnessed release capstone."""

    model: str
    unit_fingerprint_sha256: str
    selected_route: str
    installed_artifact_sha256: str
    preauthorization_id: str
    release_scope_sha256: str
    state: str = "install_readback_verified_release_capstone_required"
    readback_verified: bool = True
    release_capstone_required: bool = True
    release_authority_granted: bool = False
    generic_future_authority_granted: bool = False


class K210RouteAdapter(Protocol):
    """Narrow interface a separately qualified route implementation supplies."""

    def preflight(self, admission: K210ExecutorAdmission) -> K210AdapterPreflight: ...

    def deploy(self, admission: K210ExecutorAdmission, artifact: bytes) -> None: ...

    def readback_sha256(self, admission: K210ExecutorAdmission) -> str: ...

    def restore_stock(self, admission: K210ExecutorAdmission) -> K210RestoreResult: ...


def execution_confirmation_token(admission: K210ExecutorAdmission) -> str:
    """Return the exact typed confirmation for one admitted install scope."""

    _require_admission(admission)
    return (
        f"K210-INSTALL:{admission.model}:{admission.unit_fingerprint_sha256}:"
        f"{admission.selected_route}:{admission.installed_artifact_sha256}:"
        f"{admission.release_scope_sha256}"
    )


def verify_k210_preinstall_bundles(
    model: str,
    bundles: Mapping[str, Union[str, Path]],
    *,
    repo_root: Union[str, Path],
    corpus: str = "required",
) -> K210ExecutorAdmission:
    """Replay the canonical gauntlet and issue a sealed preinstall admission.

    The subprocess is invoked without a shell.  Every bundle must be a real,
    non-symlink directory below ``repo_root`` and the key set must be exact.
    """

    if model not in SUPPORTED_MODELS:
        raise K210ExecutorError(f"unsupported K210 executor model {model!r}")
    if corpus not in {"auto", "required"}:
        raise K210ExecutorError("executor admission requires corpus auto or required")
    if not isinstance(bundles, Mapping) or set(bundles) != set(
        PREINSTALL_BUNDLE_FLAGS
    ):
        raise K210ExecutorError("preinstall bundle set is not exact")

    root = Path(repo_root).resolve(strict=True)
    gauntlet = root / "projects/dcentos-avalon/scripts/k210_gauntlet.py"
    if not gauntlet.is_file() or gauntlet.is_symlink():
        raise K210ExecutorError("canonical gauntlet verifier is missing or indirect")
    command = [
        sys.executable,
        str(gauntlet),
        "check",
        "--model",
        model,
        "--corpus",
        corpus,
        "--format",
        "json",
    ]
    for kind, flag in PREINSTALL_BUNDLE_FLAGS.items():
        raw = Path(bundles[kind])
        candidate = raw if raw.is_absolute() else root / raw
        if candidate.is_symlink() or not candidate.is_dir():
            raise K210ExecutorError(f"{kind} bundle is missing, indirect, or not a directory")
        resolved = candidate.resolve(strict=True)
        try:
            relative = resolved.relative_to(root)
        except ValueError as exc:
            raise K210ExecutorError(f"{kind} bundle escapes the repository") from exc
        command.extend((flag, relative.as_posix()))

    completed = subprocess.run(
        command,
        cwd=root,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=180,
    )
    if completed.returncode != 0:
        raise K210ExecutorError(
            f"canonical gauntlet rejected preinstall bundles (exit {completed.returncode})"
        )
    try:
        result = json.loads(completed.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise K210ExecutorError("canonical gauntlet did not emit exact JSON") from exc
    transcript_sha256 = hashlib.sha256(
        json.dumps(command, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        + b"\0"
        + completed.stdout.encode("utf-8")
    ).hexdigest()
    return _admission_from_verified_model(result, transcript_sha256)


def execute_k210_install(
    admission: K210ExecutorAdmission,
    authorization: K210ExecutionAuthorization,
    artifact_path: Union[str, Path],
    adapter: K210RouteAdapter,
) -> K210ExecutionResult:
    """Execute one admitted route through an injected, separately qualified adapter."""

    _require_admission(admission)
    _validate_authorization(admission, authorization)
    artifact = _read_artifact(artifact_path, admission.installed_artifact_sha256)
    preflight = adapter.preflight(admission)
    if not isinstance(preflight, K210AdapterPreflight):
        raise K210ExecutorError("route adapter returned an invalid preflight")
    if (
        preflight.model != admission.model
        or preflight.unit_fingerprint_sha256 != admission.unit_fingerprint_sha256
        or preflight.selected_route != admission.selected_route
        or not preflight.stock_restore_ready
        or not preflight.independent_cutoff_ready
        or not preflight.cooling_custody_ready
        or not preflight.hash_power_off
    ):
        raise K210ExecutorError("route adapter preflight is not exact and fail-safe")

    try:
        adapter.deploy(admission, artifact)
        readback = _require_sha256(
            adapter.readback_sha256(admission), "adapter readback"
        )
        if readback != admission.installed_artifact_sha256:
            raise K210ExecutorError("installed artifact readback mismatch")
    except BaseException as exc:
        try:
            restored = adapter.restore_stock(admission)
        except BaseException as restore_exc:
            raise K210ExecutorError(
                "install failed and stock restoration is unverified"
            ) from restore_exc
        _require_verified_restore(restored)
        raise K210ExecutorError(
            "install aborted and exact stock restoration was independently verified"
        ) from exc

    return K210ExecutionResult(
        model=admission.model,
        unit_fingerprint_sha256=admission.unit_fingerprint_sha256,
        selected_route=admission.selected_route,
        installed_artifact_sha256=admission.installed_artifact_sha256,
        preauthorization_id=admission.preauthorization_id,
        release_scope_sha256=admission.release_scope_sha256,
    )


def _admission_from_verified_model(
    value: object, verification_sha256: str
) -> K210ExecutorAdmission:
    if not isinstance(value, Mapping):
        raise K210ExecutorError("gauntlet model result is not an object")
    model = value.get("id")
    if model not in SUPPORTED_MODELS:
        raise K210ExecutorError("gauntlet result is not an exact supported model")
    gates = value.get("gates")
    if not isinstance(gates, Mapping) or tuple(gates) != EXPECTED_GATE_ORDER:
        raise K210ExecutorError("gauntlet gate order is not exact")
    for gate_id in REQUIRED_QUALIFIED_GATES:
        gate = gates.get(gate_id)
        if not isinstance(gate, Mapping) or gate.get("qualifies") is not True:
            raise K210ExecutorError(f"required gate {gate_id} is not qualified")
    release_gate = gates.get("release_authority")
    if (
        not isinstance(release_gate, Mapping)
        or release_gate.get("qualifies") is not False
        or release_gate.get("state")
        != "exact_scope_preauthorized_install_pending"
        or value.get("first_blocker") != "release_authority"
        or value.get("production_ready") is not False
        or value.get("release_capstone") is not None
    ):
        raise K210ExecutorError("gauntlet result is not exact preinstall state")
    preauthorization = value.get("release_preauthorization")
    if not isinstance(preauthorization, Mapping):
        raise K210ExecutorError("release preauthorization is absent")
    if (
        preauthorization.get("state") != "verified_exact_scope_preauthorization"
        or preauthorization.get("install_authority_scope_eligible") is not True
        or preauthorization.get("authority_granted") is not False
        or preauthorization.get("generic_future_authority_granted") is not False
        or preauthorization.get("target_id") != model
    ):
        raise K210ExecutorError("release preauthorization is not narrowly eligible")

    route = preauthorization.get("selected_route")
    if route not in ROUTES:
        raise K210ExecutorError("preauthorization selected route is unsupported")
    fingerprint = _require_sha256(
        preauthorization.get("unit_fingerprint_sha256"), "unit fingerprint"
    )
    artifact = _require_sha256(
        preauthorization.get("installed_artifact_sha256"), "installed artifact"
    )
    preauthorization_id = _require_sha256(
        preauthorization.get("preauthorization_id"), "preauthorization ID"
    )
    release_scope = _require_sha256(
        preauthorization.get("release_scope_sha256"), "release scope"
    )
    verification = _require_sha256(verification_sha256, "gauntlet verification")

    for field_name in (
        "replacement_firmware_artifact",
        "rollback_qualification",
        "first_light_qualification",
        "bench_mining_qualification",
        "endurance_fault_qualification",
    ):
        result = value.get(field_name)
        if not isinstance(result, Mapping):
            raise K210ExecutorError(f"{field_name} result is absent")
        if (
            result.get("target_id") != model
            or result.get("selected_route") != route
            or result.get("unit_fingerprint_sha256") != fingerprint
            or result.get("installed_artifact_sha256") != artifact
        ):
            raise K210ExecutorError(f"{field_name} does not exact-join preauthorization")

    return K210ExecutorAdmission(
        model=model,
        unit_fingerprint_sha256=fingerprint,
        selected_route=route,
        installed_artifact_sha256=artifact,
        preauthorization_id=preauthorization_id,
        release_scope_sha256=release_scope,
        gauntlet_verification_sha256=verification,
        _seal=_ADMISSION_SEAL,
    )


def _validate_authorization(
    admission: K210ExecutorAdmission, authorization: K210ExecutionAuthorization
) -> None:
    if not isinstance(authorization, K210ExecutionAuthorization):
        raise K210ExecutorError("exact K210 execution authorization is required")
    joined = (
        authorization.model == admission.model
        and authorization.unit_fingerprint_sha256
        == admission.unit_fingerprint_sha256
        and authorization.selected_route == admission.selected_route
        and authorization.installed_artifact_sha256
        == admission.installed_artifact_sha256
        and authorization.preauthorization_id == admission.preauthorization_id
        and authorization.release_scope_sha256 == admission.release_scope_sha256
    )
    if (
        not joined
        or authorization.allow_exact_install is not True
        or authorization.acknowledge_recovery_first is not True
        or authorization.acknowledge_independent_cutoff_and_cooling is not True
        or authorization.confirmation_token != execution_confirmation_token(admission)
    ):
        raise K210ExecutorError("execution authorization is absent, broad, or mismatched")


def _read_artifact(path: Union[str, Path], expected_sha256: str) -> bytes:
    artifact = Path(path)
    if artifact.is_symlink() or not artifact.is_file():
        raise K210ExecutorError("installed artifact is missing, indirect, or not a file")
    size = artifact.stat().st_size
    if size <= 0 or size > MAX_ARTIFACT_BYTES:
        raise K210ExecutorError("installed artifact size is outside executor bounds")
    data = artifact.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise K210ExecutorError("installed artifact bytes do not match preauthorization")
    return data


def _require_admission(admission: K210ExecutorAdmission) -> None:
    if (
        not isinstance(admission, K210ExecutorAdmission)
        or admission._seal is not _ADMISSION_SEAL
    ):
        raise K210ExecutorError("fresh canonical gauntlet admission is required")


def _require_sha256(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise K210ExecutorError(f"{label} is not SHA-256")
    normalized = value.lower()
    if len(normalized) != 64 or any(
        char not in "0123456789abcdef" for char in normalized
    ):
        raise K210ExecutorError(f"{label} is not SHA-256")
    return normalized


def _require_verified_restore(value: object) -> None:
    if (
        not isinstance(value, K210RestoreResult)
        or not value.stock_bytes_restored
        or not value.full_readback_verified
        or not value.cold_boot_identity_verified
    ):
        raise K210ExecutorError("install failed and stock restoration is unverified")
