# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-gated fetch + local inspect for the G5-named signed package.

Never invents a public URL. Never contacts a miner. Never emits ``--yes``.
A download does not run unless a catalog pin already carries a verified URL
(today: none do). Operator-supplied URLs are recorded and refused, not fetched.
"""

from __future__ import annotations

import hashlib
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from dcent_toolbox.core.artifact_catalog import pin_by_filename, pinned_package_for
from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    SYSUPGRADE_AUTHORITY_PROFILE,
    UnreadableArtifactArchiveError,
    inspect_archive_contract,
    inspect_archive_contract_bytes,
    install_rejection,
)
from dcent_toolbox.core.artifact_locator import (
    ARTIFACT_STATUS_AMBIGUOUS,
    ARTIFACT_STATUS_FOUND,
    ARTIFACT_STATUS_INCOMPLETE,
    ArtifactLocateResult,
    locate_signed_artifact,
)
from dcent_toolbox.core.device_capabilities import (
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
)
from dcent_toolbox.core.install_methods import canonical_install_policy_target
from dcent_toolbox.core.install_package import _load_from_tar, read_published_sysupgrade_pair
from dcent_toolbox.core.published_sysupgrade import published_sysupgrade_target


FETCH_STATUS_NO_VERIFIED_URL = "no_verified_url"
FETCH_STATUS_BLOCKED = "blocked"
FETCH_STATUS_PLANNED = "planned"
FETCH_STATUS_NOT_NEEDED = "not_needed"
FETCH_STATUS_REFUSED = "refused"

INSPECT_STATUS_NOT_PRESENT = "not_present"
INSPECT_STATUS_UNREADABLE = "unreadable"
INSPECT_STATUS_UNSIGNED_OR_LAB = "unsigned_or_lab"
INSPECT_STATUS_HASH_MISMATCH = "hash_mismatch"
INSPECT_STATUS_BOARD_MISMATCH = "board_mismatch"
INSPECT_STATUS_ARCHIVE_SIGNATURE_INVALID = "archive_signature_invalid"
INSPECT_STATUS_OK = "ok"
INSPECT_STATUS_NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True)
class ArtifactInspectResult:
    present: bool
    inspected: bool
    inspect_ok: bool
    status: str
    path: str = ""
    reason: str = ""
    content_sha256: str = ""
    pin_sha256: str = ""
    hash_verified: bool = False
    signature_status: str = "not_verified"
    board_match: Optional[bool] = None
    archive_signature_status: str = "not_checked"

    def to_dict(self) -> dict[str, Any]:
        return {
            "present": self.present,
            "inspected": self.inspected,
            "inspect_ok": self.inspect_ok,
            "status": self.status,
            "path": self.path,
            "reason": self.reason,
            "content_sha256": self.content_sha256,
            "pin_sha256": self.pin_sha256,
            "hash_verified": self.hash_verified,
            "signature_status": self.signature_status,
            "board_match": self.board_match,
            "archive_signature_status": self.archive_signature_status,
        }


@dataclass(frozen=True)
class ArtifactFetchPlan:
    status: str
    expected_filename: str
    expected_sha256: str
    url: Optional[str]
    url_status: str
    reason: str
    next_action: str
    execution_allowed: bool = False
    download: bool = False
    destructive: bool = False
    pin_source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "expected_filename": self.expected_filename,
            "expected_sha256": self.expected_sha256,
            "url": self.url,
            "url_status": self.url_status,
            "reason": self.reason,
            "next_action": self.next_action,
            "execution_allowed": False,
            "download": False,
            "destructive": False,
            "pin_source": self.pin_source,
        }


@dataclass(frozen=True)
class ArtifactStage:
    locate: ArtifactLocateResult
    inspect: ArtifactInspectResult
    fetch: ArtifactFetchPlan

    def to_dict(self) -> dict[str, Any]:
        payload = self.locate.to_dict()
        payload["inspect"] = self.inspect.to_dict()
        payload["fetch_plan"] = self.fetch.to_dict()
        return payload


def probe_archive_signature(path: str) -> str:
    """Report Ed25519 status of a local archive. Pin-hash is a different check.

    Returns ``unsigned``, ``signed``, ``invalid``, ``unverifiable``, or
    ``not_verified`` when the file cannot be opened as a tar.
    """

    try:
        with tarfile.open(path, "r:*") as archive:
            members = {
                member.name.replace("\\", "/").rsplit("/", 1)[-1]: member
                for member in archive.getmembers()
                if member.isfile()
            }
            sig = members.get("MANIFEST.sig")
            if sig is None:
                return "unsigned"
            key = members.get("release_ed25519.pub")
            manifest = members.get("MANIFEST.json") or members.get("manifest.json")
            if key is None or manifest is None:
                return "invalid"
            from dcent_toolbox.core.install_package import verify_detached_release_signature

            sig_bytes = archive.extractfile(sig)
            key_bytes = archive.extractfile(key)
            man_bytes = archive.extractfile(manifest)
            if sig_bytes is None or key_bytes is None or man_bytes is None:
                return "invalid"
            err = verify_detached_release_signature(
                manifest_bytes=man_bytes.read(),
                signature=sig_bytes.read(),
                embedded_pubkey=key_bytes.read(),
            )
    except (OSError, tarfile.TarError):
        return "not_verified"
    if err is None:
        return "signed"
    if "UNVERIFIABLE" in err:
        return "unverifiable"
    return "invalid"


def inspect_located_artifact(locate: ArtifactLocateResult) -> ArtifactInspectResult:
    """Run the shipped archive-contract inspector on the first local match."""

    if locate.status in {ARTIFACT_STATUS_AMBIGUOUS, ARTIFACT_STATUS_INCOMPLETE}:
        return ArtifactInspectResult(
            present=False,
            inspected=False,
            inspect_ok=False,
            status=INSPECT_STATUS_NOT_APPLICABLE,
            reason="No unique package to inspect.",
        )
    if not locate.matches:
        return ArtifactInspectResult(
            present=False,
            inspected=False,
            inspect_ok=False,
            status=INSPECT_STATUS_NOT_PRESENT,
            reason="Named package is not present locally.",
        )

    match = locate.matches[0]
    path = match.get("path") or ""
    digest = (match.get("sha256") or "").lower()
    pin = pin_by_filename(match.get("filename") or "")
    pin_sha = (pin.sha256 if pin is not None else "").lower()
    hash_verified = bool(pin_sha and digest and digest == pin_sha)
    if pin_sha and digest and digest != pin_sha:
        return ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=False,
            status=INSPECT_STATUS_HASH_MISMATCH,
            path=path,
            reason="Local file SHA256 does not match the pinned release digest.",
            content_sha256=digest,
            pin_sha256=pin_sha,
            hash_verified=False,
        )

    published = None
    archive_signature_status = "not_checked"
    if match.get("detached_release_pair") == "present" or published_sysupgrade_target(Path(path).name):
        try:
            published = read_published_sysupgrade_pair(Path(path))
        except ValueError as exc:
            return ArtifactInspectResult(
                present=True, inspected=True, inspect_ok=False, status=INSPECT_STATUS_ARCHIVE_SIGNATURE_INVALID,
                path=path, reason=str(exc), content_sha256=digest, pin_sha256=pin_sha,
                archive_signature_status="invalid",
            )
        archive_signature_status = "signed"
        if hashlib.sha256(published).hexdigest() != digest:
            return ArtifactInspectResult(
                present=True, inspected=True, inspect_ok=False, status=INSPECT_STATUS_HASH_MISMATCH,
                path=path, reason="Archive changed after local discovery.", content_sha256=digest, pin_sha256=pin_sha,
                archive_signature_status=archive_signature_status,
            )

    try:
        contract = (inspect_archive_contract_bytes(published) if published is not None else inspect_archive_contract(path))
    except FileNotFoundError:
        return ArtifactInspectResult(
            present=False,
            inspected=True,
            inspect_ok=False,
            status=INSPECT_STATUS_NOT_PRESENT,
            path=path,
            reason="Match path disappeared before inspect.",
            content_sha256=digest,
            pin_sha256=pin_sha,
        )
    except (UnreadableArtifactArchiveError, ArtifactInspectionError, OSError) as exc:
        return ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=False,
            status=INSPECT_STATUS_UNREADABLE,
            path=path,
            reason=f"Local inspect failed: {exc}",
            content_sha256=digest,
            pin_sha256=pin_sha,
            hash_verified=hash_verified,
            archive_signature_status=archive_signature_status,
        )

    if contract is None:
        return ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=False,
            status=INSPECT_STATUS_UNREADABLE,
            path=path,
            reason="Archive has no recognized DCENT_OS contract.",
            content_sha256=digest,
            pin_sha256=pin_sha,
            hash_verified=hash_verified,
            archive_signature_status=archive_signature_status,
        )

    board = locate.board_target
    if published is not None:
        board = canonical_install_policy_target(board)
    contract_board = (contract.board_target or contract.board or "").strip()
    board_match = bool(board) and contract_board == board
    if board and contract_board and contract_board != board:
        return ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=False,
            status=INSPECT_STATUS_BOARD_MISMATCH,
            path=path,
            reason=(
                f"Package board_target {contract_board!r} does not match {board!r}."
            ),
            content_sha256=digest,
            pin_sha256=pin_sha,
            hash_verified=hash_verified,
            board_match=False,
            archive_signature_status=archive_signature_status,
        )

    rejection = install_rejection(contract)
    if (
        contract.is_unsigned_lab_planning_contract
        or contract.installable is False
        or rejection
        or contract.manifest_profile != SYSUPGRADE_AUTHORITY_PROFILE
    ):
        return ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=False,
            status=INSPECT_STATUS_UNSIGNED_OR_LAB,
            path=path,
            reason=rejection
            or "Inspected package is unsigned/lab planning, not a signed release.",
            content_sha256=digest,
            pin_sha256=pin_sha,
            hash_verified=hash_verified,
            board_match=board_match if board else None,
            archive_signature_status=archive_signature_status,
        )

    if published is not None:
        try:
            package = _load_from_tar(Path(path), published_bytes=published)
            errors = package.validate()
        except (RuntimeError, ValueError, tarfile.TarError) as exc:
            errors = [str(exc)]
        return ArtifactInspectResult(
            present=True, inspected=True, inspect_ok=not errors,
            status=INSPECT_STATUS_UNREADABLE if errors else INSPECT_STATUS_OK, path=path,
            reason="; ".join(errors) if errors else "Published archive, signed manifest, and declared payloads verified.",
            content_sha256=digest, pin_sha256=pin_sha, hash_verified=hash_verified,
            signature_status="not_verified" if errors else "signed", board_match=board_match,
            archive_signature_status=archive_signature_status,
        )

    # A readable authority contract plus matching pin hash is inspect_ok.
    # That is still not a miner write and is not a live HTTPS fetch.
    # Ed25519 is probed separately; pin-hash alone is not a signature.
    sig_status = probe_archive_signature(path)
    inspect_ok = hash_verified and board_match and bool(contract.installable)
    if inspect_ok:
        proof = "signed" if sig_status == "signed" else "pin_hash_verified"
        return ArtifactInspectResult(
            present=True,
            inspected=True,
            inspect_ok=True,
            status=INSPECT_STATUS_OK,
            path=path,
            reason=(
                "Local package inspected; pin hash matches. "
                + (
                    "Ed25519 verified. "
                    if proof == "signed"
                    else "Pin-hash is not Ed25519. "
                )
                + "Install stays plan-only."
            ),
            content_sha256=digest,
            pin_sha256=pin_sha,
            hash_verified=True,
            signature_status=proof,
            board_match=True,
        )
    return ArtifactInspectResult(
        present=True,
        inspected=True,
        inspect_ok=False,
        status=INSPECT_STATUS_UNSIGNED_OR_LAB,
        path=path,
        reason=(
            "Inspected a recognizable archive but it is not a pin-verified "
            "signed customer package."
        ),
        content_sha256=digest,
        pin_sha256=pin_sha,
        hash_verified=hash_verified,
        board_match=board_match if board else None,
    )


def _family_token(text: str) -> str:
    lower = (text or "").lower()
    if "s19k" in lower:
        return "s19k"
    if "s21pro" in lower:
        return "s21pro"
    if "s21xp" in lower:
        return "s21xp"
    if "s21" in lower:
        return "s21"
    return ""


def plan_artifact_fetch(
    locate: ArtifactLocateResult,
    *,
    url: str | None = None,
) -> ArtifactFetchPlan:
    """Plan a fetch of the already-named package. Does not download."""

    if locate.status in {ARTIFACT_STATUS_AMBIGUOUS, ARTIFACT_STATUS_INCOMPLETE}:
        return ArtifactFetchPlan(
            status=FETCH_STATUS_BLOCKED,
            expected_filename="",
            expected_sha256="",
            url=None,
            url_status="not_applicable",
            reason=locate.reason or "Control board is not unique; refusing to fetch a package.",
            next_action=locate.next_action or "dcent fingerprint <miner-ip>",
        )

    pin = pinned_package_for(
        board_target=locate.board_target,
        expected_filenames=locate.expected_filenames,
    )
    expected_name = pin.filename if pin else (
        locate.expected_filenames[0] if locate.expected_filenames else ""
    )
    expected_sha = pin.sha256 if pin else ""
    pin_source = pin.source if pin else ""

    if locate.status == ARTIFACT_STATUS_FOUND:
        selected = locate.matches[0]
        if selected.get("detached_release_pair") == "present":
            expected_name = selected["filename"]
            local_pin = pin_by_filename(expected_name)
            expected_sha = local_pin.sha256 if local_pin else ""
            pin_source = local_pin.source if local_pin else ""
        return ArtifactFetchPlan(
            status=FETCH_STATUS_NOT_NEEDED,
            expected_filename=expected_name,
            expected_sha256=expected_sha,
            url=None,
            url_status="not_applicable",
            reason="A local file already matches the expected name. Inspect it; do not fetch.",
            next_action=locate.next_action,
            pin_source=pin_source,
        )

    offered = (url or "").strip()
    if offered:
        parsed = urlparse(offered)
        basename = Path(parsed.path).name
        expected = {name.lower() for name in locate.expected_filenames}
        board_bucket = _family_token(locate.board_target)
        file_bucket = _family_token(basename)
        if parsed.scheme.lower() != "https":
            return ArtifactFetchPlan(
                status=FETCH_STATUS_REFUSED,
                expected_filename=expected_name,
                expected_sha256=expected_sha,
                url=None,
                url_status="operator_url_refused",
                reason=(
                    "Operator URL refused: only a catalog-pinned https URL may be "
                    "planned, and none is published. file:// and http:// are not accepted."
                ),
                next_action=locate.next_action,
                pin_source=pin_source,
            )
        if expected and basename.lower() not in expected:
            return ArtifactFetchPlan(
                status=FETCH_STATUS_REFUSED,
                expected_filename=expected_name,
                expected_sha256=expected_sha,
                url=None,
                url_status="operator_url_refused",
                reason=(
                    f"Operator URL basename {basename!r} is not an expected "
                    f"package for {locate.board_target}."
                ),
                next_action=locate.next_action,
                pin_source=pin_source,
            )
        if (
            board_bucket
            and file_bucket
            and board_bucket != file_bucket
            and {board_bucket, file_bucket} & {"s19k", "s21", "s21pro", "s21xp"}
        ):
            return ArtifactFetchPlan(
                status=FETCH_STATUS_REFUSED,
                expected_filename=expected_name,
                expected_sha256=expected_sha,
                url=None,
                url_status="operator_url_refused",
                reason="Operator URL refused: S19k Pro is not S21.",
                next_action=locate.next_action,
                pin_source=pin_source,
            )
        if pin is None or pin.url is None or offered != pin.url:
            return ArtifactFetchPlan(
                status=FETCH_STATUS_REFUSED,
                expected_filename=expected_name,
                expected_sha256=expected_sha,
                url=None,
                url_status="operator_url_not_in_catalog",
                reason=(
                    "Operator URL is not the catalog-pinned publication URL "
                    "(none is published). Toolbox will not invent or fetch it."
                ),
                next_action=locate.next_action,
                pin_source=pin_source,
            )

    if pin is not None and pin.url:
        return ArtifactFetchPlan(
            status=FETCH_STATUS_PLANNED,
            expected_filename=pin.filename,
            expected_sha256=pin.sha256,
            url=pin.url,
            url_status="catalog",
            reason="Catalog lists a verified URL. Fetch stays plan-only until download is separately authorized.",
            next_action=f"dcent artifact --board {locate.board_target}  # fetch remains plan-only",
            pin_source=pin.source,
        )

    reason = (
        f"No verified public URL is published for {expected_name or locate.board_target}. "
        "Toolbox will not invent one. Obtain the named file yourself, then "
        "`dcent package inspect <path>`."
    )
    if pin is not None:
        reason = (
            f"Pinned digest for {pin.filename} is {pin.sha256[:16]}… "
            f"({pin.source}). Public HTTPS URL is unpublished. "
            "Toolbox will not invent a download link."
        )
    return ArtifactFetchPlan(
        status=FETCH_STATUS_NO_VERIFIED_URL,
        expected_filename=expected_name,
        expected_sha256=expected_sha,
        url=None,
        url_status="unpublished" if pin is not None else "none",
        reason=reason,
        next_action=locate.next_action,
        pin_source=pin_source,
    )


def build_artifact_stage(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
    search_roots=None,
    url: str | None = None,
) -> ArtifactStage:
    if profile is None and obs is not None:
        profile = build_capability_profile(obs)
    locate = locate_signed_artifact(obs, profile=profile, search_roots=search_roots)
    inspect = inspect_located_artifact(locate)
    fetch = plan_artifact_fetch(locate, url=url)
    return ArtifactStage(locate=locate, inspect=inspect, fetch=fetch)
