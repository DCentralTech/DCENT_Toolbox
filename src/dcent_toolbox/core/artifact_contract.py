# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Local, bounded inspection of DCENT_OS artifact intent.

An archive extension is a transport hint, not authorization to install it.
This module reads only recognized manifest members and exposes the artifact
kind separately from the code that chooses an upload or install transport.
Unknown vendor archives remain unknown; recognized DCENT_OS artifacts fail
closed when their manifest is ambiguous, malformed, or explicitly
non-installable.
"""

from __future__ import annotations

import io
import json
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


MAX_ARCHIVE_MEMBERS = 4096
MAX_MANIFEST_BYTES = 64 * 1024
_ANALYSIS_MANIFEST = "analysis_manifest.json"
_INSTALL_MANIFEST = "manifest.json"
_KNOWN_MANIFESTS = {_ANALYSIS_MANIFEST, _INSTALL_MANIFEST}
_NONINSTALLABLE_KINDS = {"offline_analysis", "sdcard_payload"}
SYSUPGRADE_AUTHORITY_PROFILE = "dcentos.sysupgrade-authority/v1"
SYSUPGRADE_UNSIGNED_LAB_PROFILE = "dcentos.sysupgrade-unsigned-lab/v1"


class ArtifactInspectionError(RuntimeError):
    """The local artifact contract could not be inspected safely."""


class UnreadableArtifactArchiveError(ArtifactInspectionError):
    """The candidate cannot be parsed as a tar archive."""


class NonInstallableArtifactError(RuntimeError):
    """An artifact has a valid purpose, but persistent install is not it."""


@dataclass(frozen=True)
class ArtifactContract:
    """Normalized intent from one authoritative artifact manifest."""

    manifest_name: str
    schema: int
    manifest_profile: str
    product: str
    package_type: str
    board: str
    board_target: str
    version: str
    status: str
    maturity: str
    installable: bool | None
    authority_rejection: str | None = None
    unsigned_lab_rejection: str | None = None

    @property
    def is_analysis_manifest(self) -> bool:
        return self.manifest_name == _ANALYSIS_MANIFEST

    @property
    def is_unsigned_lab_planning_contract(self) -> bool:
        """Whether this is exact unsigned-lab structure, never authority."""

        return (
            self.manifest_profile == SYSUPGRADE_UNSIGNED_LAB_PROFILE
            and self.unsigned_lab_rejection is None
        )


def _member_basename(name: str) -> str:
    return name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()


class _DuplicateManifestKey(ValueError):
    """Raised before JSON policy parsing can collapse duplicate object keys."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateManifestKey(key)
        result[key] = value
    return result


def parse_manifest_json(raw: bytes, *, manifest_name: str) -> dict[str, Any]:
    """Parse one manifest object while rejecting duplicate keys recursively.

    Python's default ``json.loads`` keeps the last occurrence of a duplicate
    key. That is unsafe for signed policy because another consumer may select a
    different occurrence. ``object_pairs_hook`` runs for every nested object,
    so payload declarations receive the same unique-key guarantee as the root.
    """

    try:
        decoded: Any = json.loads(raw, object_pairs_hook=_unique_object)
    except _DuplicateManifestKey as exc:
        raise ArtifactInspectionError(
            f"{manifest_name} contains duplicate object key {exc.args[0]!r}"
        ) from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactInspectionError(
            f"{manifest_name} is not valid UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(decoded, dict):
        raise ArtifactInspectionError(f"{manifest_name} must contain a JSON object")
    return decoded


def _authority_v1_rejection(
    decoded: dict[str, Any],
    *,
    payload_prefix: str,
) -> str | None:
    """Return a canonical-field rejection for an authority-v1 assertion.

    Historical manifests may use camelCase aliases and remain useful for
    inspection. They cannot, however, mint the v1 persistent-write authority:
    all consumers must bind the same exact field names.
    """

    profile = decoded.get("manifest_profile")
    if not isinstance(profile, str) or profile.strip() != SYSUPGRADE_AUTHORITY_PROFILE:
        return None
    if profile != SYSUPGRADE_AUTHORITY_PROFILE:
        return (
            "DCENT_OS sysupgrade authority-v1 manifest_profile must match "
            "exactly without surrounding whitespace"
        )

    canonical_fields = (
        "schema",
        "manifest_profile",
        "product",
        "package_type",
        "installable",
        "artifact_maturity",
        "board",
        "board_target",
        "version",
        "status",
        "payloads",
    )
    missing = [field for field in canonical_fields if field not in decoded]
    if missing:
        return (
            "DCENT_OS sysupgrade authority-v1 requires exact canonical field(s): "
            + ", ".join(missing)
        )

    exact_values = {
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
    }
    for field, expected in exact_values.items():
        if decoded[field] != expected:
            return (
                f"DCENT_OS sysupgrade authority-v1 field {field!r} must equal "
                f"{expected!r} exactly"
            )

    if decoded["installable"] is False:
        return "artifact manifest explicitly declares installable false"
    if decoded["installable"] is not True:
        return "DCENT_OS sysupgrade authority-v1 requires boolean installable=true"
    if decoded["artifact_maturity"] != "experimental":
        return (
            "DCENT_OS sysupgrade authority-v1 artifact_maturity must be exactly "
            "'experimental'"
        )

    for field in ("board", "board_target"):
        value = decoded[field]
        if not isinstance(value, str) or not value:
            return "DCENT_OS sysupgrade manifest requires board and board_target"
        if value != value.strip():
            return (
                f"DCENT_OS sysupgrade authority-v1 field {field!r} must be a "
                "non-empty exact string without surrounding whitespace"
            )
    if decoded["board"] != decoded["board_target"]:
        return "DCENT_OS sysupgrade authority-v1 board and board_target must match exactly"

    expected_prefix = f"sysupgrade-{decoded['board_target']}"
    if payload_prefix != expected_prefix:
        return (
            f"DCENT_OS sysupgrade authority-v1 payload directory {payload_prefix!r} "
            f"does not match {expected_prefix!r}"
        )

    version = decoded["version"]
    if (
        not isinstance(version, str)
        or not version
        or version != version.strip()
    ):
        return "DCENT_OS sysupgrade authority-v1 requires a non-empty string version"

    status = decoded["status"]
    if (
        not isinstance(status, str)
        or not status
        or status != status.strip()
        or status == "lab_unsigned"
    ):
        return (
            "DCENT_OS sysupgrade authority-v1 status must be an exact non-empty "
            "string other than 'lab_unsigned'"
        )
    for forbidden in ("ota_intermediate_cert", "ota_revoked_intermediates"):
        if forbidden in decoded:
            return f"DCENT_OS sysupgrade authority-v1 forbids {forbidden!r}"

    payloads = decoded["payloads"]
    if not isinstance(payloads, dict):
        return "DCENT_OS sysupgrade authority-v1 payloads must be an object"
    supported = {
        "kernel": "kernel",
        "rootfs": "root",
        "metadata": "METADATA",
        "verification_key": "release_ed25519.pub",
        "bitstream": "fpga_bitstream.bit",
    }
    unsupported = sorted(set(payloads) - set(supported))
    if unsupported:
        return "DCENT_OS sysupgrade authority-v1 has unsupported payload kind(s): " + ", ".join(unsupported)
    for required_kind in ("kernel", "rootfs", "metadata", "verification_key"):
        if required_kind not in payloads:
            return f"DCENT_OS sysupgrade authority-v1 requires payload kind {required_kind!r}"
    for kind, declaration in payloads.items():
        if not isinstance(declaration, dict):
            return f"DCENT_OS sysupgrade authority-v1 payload {kind!r} must be an object"
        if declaration.get("path") != f"{expected_prefix}/{supported[kind]}":
            return f"DCENT_OS sysupgrade authority-v1 payload {kind!r} has a non-canonical path"
        size = declaration.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            return f"DCENT_OS sysupgrade authority-v1 payload {kind!r} size must be a positive integer"
        digest = declaration.get("sha256")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            return f"DCENT_OS sysupgrade authority-v1 payload {kind!r} sha256 must be lowercase hexadecimal"
    return None


def _unsigned_lab_v1_rejection(
    decoded: dict[str, Any],
    *,
    payload_prefix: str,
) -> str | None:
    """Validate the exact non-authoritative lab profile for plan loading."""

    profile = decoded.get("manifest_profile")
    if not isinstance(profile, str) or profile.strip() != SYSUPGRADE_UNSIGNED_LAB_PROFILE:
        return None
    if profile != SYSUPGRADE_UNSIGNED_LAB_PROFILE:
        return "unsigned-lab manifest_profile must match exactly"

    required = (
        "schema",
        "manifest_profile",
        "product",
        "package_type",
        "installable",
        "artifact_maturity",
        "board",
        "board_target",
        "version",
        "status",
        "payloads",
    )
    missing = [field for field in required if field not in decoded]
    if missing:
        return "unsigned-lab profile requires exact field(s): " + ", ".join(missing)
    if decoded["schema"] != 1 or isinstance(decoded["schema"], bool):
        return "unsigned-lab schema must be integer 1"
    if decoded["product"] != "DCENT_OS" or decoded["package_type"] != "sysupgrade":
        return "unsigned-lab product/package_type must be exact DCENT_OS sysupgrade"
    if decoded["installable"] is not True:
        return "unsigned-lab profile requires boolean installable=true"
    if decoded["artifact_maturity"] != "experimental":
        return "unsigned-lab artifact_maturity must be exactly 'experimental'"
    if decoded["status"] != "lab_unsigned":
        return "unsigned-lab profile requires exact status 'lab_unsigned'"
    for forbidden in ("ota_intermediate_cert", "ota_revoked_intermediates"):
        if forbidden in decoded:
            return f"unsigned-lab profile forbids authority field {forbidden!r}"

    board = decoded["board"]
    board_target = decoded["board_target"]
    version = decoded["version"]
    for field, value in (
        ("board", board),
        ("board_target", board_target),
        ("version", version),
    ):
        if not isinstance(value, str) or not value or value != value.strip():
            return f"unsigned-lab field {field!r} must be an exact non-empty string"
    if board != board_target:
        return "unsigned-lab board and board_target must match exactly"
    expected_prefix = f"sysupgrade-{board_target}"
    if payload_prefix != expected_prefix:
        return (
            f"unsigned-lab payload directory {payload_prefix!r} does not match "
            f"{expected_prefix!r}"
        )

    payloads = decoded["payloads"]
    if not isinstance(payloads, dict):
        return "unsigned-lab payloads must be an object"
    if "verification_key" in payloads:
        return "unsigned-lab profile forbids payload kind 'verification_key'"
    supported = {
        "kernel": "kernel",
        "rootfs": "root",
        "metadata": "METADATA",
        "bitstream": "fpga_bitstream.bit",
    }
    unsupported = sorted(set(payloads) - set(supported))
    if unsupported:
        return "unsigned-lab profile has unsupported payload kind(s): " + ", ".join(unsupported)
    for required_kind in ("kernel", "rootfs", "metadata"):
        if required_kind not in payloads:
            return f"unsigned-lab profile requires payload kind {required_kind!r}"
    for kind, declaration in payloads.items():
        if not isinstance(declaration, dict):
            return f"unsigned-lab payload {kind!r} must be an object"
        if declaration.get("path") != f"{expected_prefix}/{supported[kind]}":
            return f"unsigned-lab payload {kind!r} has a non-canonical path"
        size = declaration.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            return f"unsigned-lab payload {kind!r} size must be a positive integer"
        digest = declaration.get("sha256")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            return f"unsigned-lab payload {kind!r} sha256 must be lowercase hexadecimal"
    return None


def _parse_manifest(
    raw: bytes,
    *,
    manifest_name: str,
    payload_prefix: str = "",
) -> ArtifactContract:
    decoded = parse_manifest_json(raw, manifest_name=manifest_name)

    schema = decoded.get("schema", 0)
    manifest_profile = decoded.get("manifest_profile", "")
    package_type = decoded.get("package_type", decoded.get("packageType", ""))
    product = decoded.get("product", "")
    board = decoded.get("board", "")
    board_target = decoded.get("board_target", decoded.get("boardTarget", ""))
    version = decoded.get("version", "")
    status = decoded.get("status", "")
    maturity = decoded.get("artifact_maturity", decoded.get("maturity", ""))
    installable = decoded.get("installable")

    for field_name, value in (
        ("manifest_profile", manifest_profile),
        ("product", product),
        ("package_type", package_type),
        ("board", board),
        ("board_target", board_target),
        ("version", version),
        ("status", status),
        ("maturity", maturity),
    ):
        if not isinstance(value, str):
            raise ArtifactInspectionError(
                f"{manifest_name} field {field_name!r} must be a string"
            )
    if not isinstance(schema, int) or isinstance(schema, bool):
        raise ArtifactInspectionError(
            f"{manifest_name} field 'schema' must be an integer when present"
        )
    if installable is not None and not isinstance(installable, bool):
        raise ArtifactInspectionError(
            f"{manifest_name} field 'installable' must be a boolean when present"
        )

    contract = ArtifactContract(
        manifest_name=manifest_name,
        schema=schema,
        manifest_profile=manifest_profile.strip(),
        product=product.strip(),
        package_type=package_type.strip().lower(),
        board=board.strip(),
        board_target=board_target.strip(),
        version=version.strip(),
        status=status.strip(),
        maturity=maturity.strip().lower(),
        installable=installable,
        authority_rejection=_authority_v1_rejection(
            decoded,
            payload_prefix=payload_prefix,
        ),
        unsigned_lab_rejection=_unsigned_lab_v1_rejection(
            decoded,
            payload_prefix=payload_prefix,
        ),
    )
    if contract.is_analysis_manifest:
        if contract.product != "DCENT_OS":
            raise ArtifactInspectionError(
                "ANALYSIS_MANIFEST.json must identify product DCENT_OS"
            )
        if contract.package_type != "offline_analysis":
            raise ArtifactInspectionError(
                "ANALYSIS_MANIFEST.json must declare package_type offline_analysis"
            )
        if contract.installable is not False:
            raise ArtifactInspectionError(
                "ANALYSIS_MANIFEST.json must explicitly declare installable false"
            )
    return contract


def _select_contract(contracts: list[ArtifactContract]) -> ArtifactContract | None:
    analyses = [contract for contract in contracts if contract.is_analysis_manifest]
    if len(analyses) > 1:
        raise ArtifactInspectionError("archive contains duplicate ANALYSIS_MANIFEST.json files")
    if analyses:
        if len(contracts) != 1:
            raise ArtifactInspectionError(
                "offline-analysis archive contains an ambiguous second artifact manifest"
            )
        return analyses[0]

    if len(contracts) > 1:
        raise ArtifactInspectionError("archive contains duplicate MANIFEST.json files")
    return contracts[0] if contracts else None


def _inspect_open_archive(archive: tarfile.TarFile) -> ArtifactContract | None:
    """Inspect recognized manifests in an already-open bounded archive."""

    contracts: list[ArtifactContract] = []
    for index, member in enumerate(archive, start=1):
        if index > MAX_ARCHIVE_MEMBERS:
            raise ArtifactInspectionError(
                f"archive exceeds the {MAX_ARCHIVE_MEMBERS}-member inspection limit"
            )
        manifest_name = _member_basename(member.name)
        if manifest_name not in _KNOWN_MANIFESTS:
            continue
        if not member.isfile():
            raise ArtifactInspectionError(
                f"reserved manifest member {member.name!r} must be a regular file"
            )
        if member.size < 0 or member.size > MAX_MANIFEST_BYTES:
            raise ArtifactInspectionError(
                f"{manifest_name} exceeds the {MAX_MANIFEST_BYTES}-byte limit"
            )
        stream = archive.extractfile(member)
        if stream is None:
            raise ArtifactInspectionError(f"cannot read {manifest_name}")
        raw = stream.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) != member.size or len(raw) > MAX_MANIFEST_BYTES:
            raise ArtifactInspectionError(
                f"{manifest_name} length does not match its tar header"
            )
        normalized_name = member.name.replace("\\", "/").rstrip("/")
        payload_prefix = (
            normalized_name.rsplit("/", 1)[0]
            if "/" in normalized_name
            else ""
        )
        contracts.append(
            _parse_manifest(
                raw,
                manifest_name=manifest_name,
                payload_prefix=payload_prefix,
            )
        )
    return _select_contract(contracts)


def inspect_archive_contract(path: str | Path) -> ArtifactContract | None:
    """Inspect recognized tar manifests without extracting archive contents.

    The member count and manifest size are bounded so a local preflight cannot
    be turned into unbounded metadata or memory consumption. Ordinary payload
    members are never read.
    """

    artifact = Path(path)
    try:
        with tarfile.open(artifact, "r:*") as archive:
            return _inspect_open_archive(archive)
    except ArtifactInspectionError:
        raise
    except FileNotFoundError:
        # Preserve the public loader contract for a path that does not exist.
        # Callers distinguish a missing operator-supplied path from an existing
        # archive whose structure is unreadable or hostile.
        raise
    except (OSError, tarfile.TarError) as exc:
        raise UnreadableArtifactArchiveError(
            f"archive is not a readable tar package: {exc}"
        ) from exc


def inspect_archive_contract_bytes(raw_archive: bytes) -> ArtifactContract | None:
    """Inspect an immutable archive snapshot already bounded by its caller."""

    try:
        with tarfile.open(fileobj=io.BytesIO(raw_archive), mode="r:*") as archive:
            return _inspect_open_archive(archive)
    except ArtifactInspectionError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise UnreadableArtifactArchiveError(
            f"archive is not a readable tar package: {exc}"
        ) from exc


def inspect_directory_contract(path: str | Path) -> ArtifactContract | None:
    """Inspect a loose artifact directory using the same contract rules."""

    directory = Path(path)
    contracts: list[ArtifactContract] = []
    # Candidate spellings intentionally cover historical upper/lower-case
    # names.  On case-insensitive filesystems those spellings can resolve to
    # the same directory entry while retaining different Path text.  Track
    # the filesystem identity so one manifest is not falsely reported as a
    # duplicate; genuinely distinct case-sensitive entries remain ambiguous.
    seen_manifests: set[tuple[int, int]] = set()
    for filename in ("ANALYSIS_MANIFEST.json", "MANIFEST.json", "manifest.json"):
        manifest = directory / filename
        if not manifest.exists():
            continue
        if not manifest.is_file() or manifest.is_symlink():
            raise ArtifactInspectionError(f"{filename} must be a regular file")
        try:
            stat = manifest.stat()
            file_identity = (stat.st_dev, stat.st_ino)
            if file_identity in seen_manifests:
                continue
            seen_manifests.add(file_identity)
            size = stat.st_size
            if size < 0 or size > MAX_MANIFEST_BYTES:
                raise ArtifactInspectionError(
                    f"{filename} exceeds the {MAX_MANIFEST_BYTES}-byte limit"
                )
            raw = manifest.read_bytes()
        except OSError as exc:
            raise ArtifactInspectionError(f"cannot read {filename}: {exc}") from exc
        contracts.append(
            _parse_manifest(
                raw,
                manifest_name=filename.lower(),
                payload_prefix=directory.name,
            )
        )
    return _select_contract(contracts)


def install_rejection(contract: ArtifactContract | None) -> str | None:
    """Return why an artifact cannot enter a persistent-install workflow."""

    if contract is None:
        return None
    if contract.is_analysis_manifest or contract.package_type in _NONINSTALLABLE_KINDS:
        return (
            f"artifact is package_type {contract.package_type or '<missing>'}, "
            "which is intentionally non-installable"
        )
    if contract.authority_rejection:
        return contract.authority_rejection
    if contract.manifest_profile == SYSUPGRADE_UNSIGNED_LAB_PROFILE:
        if contract.unsigned_lab_rejection:
            return contract.unsigned_lab_rejection
        return (
            "DCENT_OS unsigned-lab sysupgrade is structurally inspectable but "
            "does not carry persistent-install authority"
        )
    if contract.installable is False:
        return "artifact manifest explicitly declares installable false"
    if contract.product == "DCENT_OS" and contract.package_type != "sysupgrade":
        return (
            "DCENT_OS persistent install requires package_type sysupgrade; "
            f"found {contract.package_type or '<missing>'}"
        )
    if contract.product == "DCENT_OS" and contract.package_type == "sysupgrade":
        if contract.schema != 1:
            return "DCENT_OS sysupgrade manifest must use schema 1"
        if contract.manifest_profile != SYSUPGRADE_AUTHORITY_PROFILE:
            return (
                "DCENT_OS sysupgrade manifest is legacy/non-authorizing: "
                f"missing {SYSUPGRADE_AUTHORITY_PROFILE}"
            )
        if contract.installable is not True:
            return "DCENT_OS sysupgrade manifest must explicitly declare installable true"
        if contract.maturity != "experimental":
            return (
                "DCENT_OS sysupgrade authority-v1 artifact_maturity must be "
                "exactly 'experimental'"
            )
        if not contract.board or not contract.board_target:
            return "DCENT_OS sysupgrade manifest requires board and board_target"
        if contract.board != contract.board_target:
            return "DCENT_OS sysupgrade manifest board and board_target must match exactly"
        if not contract.version:
            return "DCENT_OS sysupgrade manifest requires a non-empty version"
    return None


def web_upload_rejection(contract: ArtifactContract | None) -> str | None:
    """Return why a recognized artifact cannot enter the raw web-upload lane."""

    rejection = install_rejection(contract)
    if rejection is None:
        return None
    return f"Refusing web upload: {rejection}. Keep this artifact offline."
