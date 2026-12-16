# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-only locator for the signed DCENT_OS package a board actually needs.

North Star Install step: after Identify names a unique control board, name the
exact expected artifact or honestly say it is missing. Never fetches, never
contacts a miner, never emits ``--yes``. Ambiguous marketing names do not pick
a package. S19k Pro is never offered an S21 package (and the reverse).
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from dcent_toolbox.core.device_capabilities import (
    STATUS_AMBIGUOUS,
    STATUS_INCOMPLETE,
    DeviceCapabilityProfile,
    DeviceObservation,
    build_capability_profile,
    observations_from_mapping,
)
from dcent_toolbox.core.flash_readiness import (
    FlashReadinessRow,
    build_flash_readiness,
)
from dcent_toolbox.core.install_methods import canonical_install_policy_target
from dcent_toolbox.core.install_package import MAX_INSTALL_ARCHIVE_SIZE
from dcent_toolbox.core.published_sysupgrade import has_published_sysupgrade_pair, published_sysupgrade_target
from dcent_toolbox.core.s19k_honesty import is_s19k_board_target


ARTIFACT_STATUS_FOUND = "found"
ARTIFACT_STATUS_MISSING = "missing"
ARTIFACT_STATUS_AMBIGUOUS = "ambiguous"
ARTIFACT_STATUS_INCOMPLETE = "incomplete"
ARTIFACT_STATUS_UNSUPPORTED = "unsupported"

_FILE_SUFFIX = re.compile(
    r"\.(tar|tar\.gz|tgz|img|bin|json|dcent)(\.sig)?$",
    re.IGNORECASE,
)
_HINT_PREFIXES = (
    "expected build output:",
    "expected extraction output:",
)
_SKIP_DIR_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        "target",
    }
)
_MAX_WALK_FILES = 500
_MAX_WALK_DEPTH = 2
_ENV_SEARCH_DIRS = ("DCENT_ARTIFACT_DIR", "DCENT_FIRMWARE_DIR")

# Amlogic S19k package slugs only. CVitek `cv1835-s19kpro` is a different board.
_AML_S19K_TARGETS = frozenset(
    {
        "amlogic-s19k",
        "am3-s19k",
        "am3-aml-s19kpro",
    }
)

# Extra published names that readiness may list under a monorepo path or a
# different slug. Never attach the AML S19k pair to a CVitek target.
_CUSTOMER_PACKAGE_ALIASES: dict[str, tuple[str, ...]] = {
    "am1-s9": ("dcentos-sysupgrade-am1-s9.tar",),
    "am2-s19jpro-zynq": ("dcentos-sysupgrade-am2-s19jpro.tar",),
    "amlogic-s19k": (
        "dcentos-sysupgrade-am3-s19k.tar",
        "dcentos-sysupgrade-am3-s19kpro.tar",
    ),
    "am3-s19k": (
        "dcentos-sysupgrade-am3-s19k.tar",
        "dcentos-sysupgrade-am3-s19kpro.tar",
    ),
    "am3-aml-s19kpro": (
        "dcentos-sysupgrade-am3-s19k.tar",
        "dcentos-sysupgrade-am3-s19kpro.tar",
    ),
}


def _token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").strip().lower())


def _sku_bucket(text: str) -> str:
    """Coarse SKU bucket used only to refuse S19k ↔ S21 substitution."""

    t = _token(text)
    if not t:
        return ""
    if "s19k" in t:
        return "s19k"
    if "s21pro" in t:
        return "s21pro"
    if "s21xp" in t:
        return "s21xp"
    if re.search(r"s21(?!j)", t):
        return "s21"
    return ""


def _package_family(text: str) -> str:
    """Control-board family hinted by a package filename or board target."""

    t = (text or "").replace("\\", "/").lower()
    base = t.rsplit("/", 1)[-1]
    if "cv1835" in base or "cvitek" in base:
        return "cv1835"
    if "am3-bb" in base or "am3bb" in base:
        return "am3-bb"
    if "xil1" in base or base.startswith("dcentos-sysupgrade-am1"):
        return "am1"
    if "xil3" in base or "sysupgrade-am2" in base or "am2-s19j" in base:
        return "am2"
    if base.startswith(("dcentos-sysupgrade-am3", "dcentos_aml3_")) or "amlogic" in base:
        return "amlogic"
    if base.startswith("amlogic-") or base.startswith("am3-s") or base.startswith("am3-t"):
        return "amlogic"
    if base.startswith("am1-"):
        return "am1"
    if base.startswith("am2-"):
        return "am2"
    if base.startswith("cv1835-"):
        return "cv1835"
    return ""


def _is_customer_dcentos_package(name: str) -> bool:
    """True only for published DCENT_OS / DCENT_axe customer package names.

    Vendor farm archives, lab SD images, and unsigned extraction `.bin`
    files are held evidence, not the signed package G5 is allowed to name.
    """

    if not name or " " in name:
        return False
    lower = name.lower()
    if "vnish" in lower or "vnishfarm" in lower:
        return False
    if "offline-analysis" in lower:
        return False
    if lower.endswith(".img"):
        return False
    if lower.startswith("dcentos-amlogic-") and lower.endswith(".bin"):
        return False
    if lower.startswith("dcentos-sysupgrade-") and lower.endswith(".tar"):
        return True
    if published_sysupgrade_target(name):
        return True
    if lower.startswith("dcentos_xil") and lower.endswith(".tar"):
        return True
    if name.startswith("DCENTOS_XIL") and name.endswith(".tar"):
        return True
    if lower.startswith("dcentaxe-") and lower.endswith((".bin", ".json")):
        return True
    return False


def _basename_from_hint(hint: str) -> str | None:
    text = (hint or "").strip()
    if not text:
        return None
    lowered = text.lower()
    for prefix in _HINT_PREFIXES:
        if lowered.startswith(prefix):
            text = text[len(prefix) :].strip()
            break
    name = Path(text.replace("\\", "/")).name
    if not name or not _FILE_SUFFIX.search(name):
        return None
    if " " in name:
        return None
    return name


@lru_cache(maxsize=1)
def _readiness_index() -> dict[str, FlashReadinessRow]:
    """One flash-readiness walk per process. The matrix is static."""

    return {row.board_target: row for row in build_flash_readiness()}


def _readiness_row(board_target: str) -> FlashReadinessRow | None:
    target = (board_target or "").strip()
    if not target:
        return None
    return _readiness_index().get(target)


def expected_filenames_for_board(board_target: str) -> tuple[str, ...]:
    """Customer-facing signed DCENT_OS / DCENT_axe package names.

    Only harvests readiness hints that are published customer packages
    (``DCENTOS_XIL*.tar``, ``dcentos-sysupgrade-*.tar``, ``dcentaxe-*``).
    Vendor farm archives, lab SD images, and extraction ``.bin`` files are
    dropped. Conventional aliases are explicit and never attach Amlogic
    S19k tarballs to a CVitek board.
    """

    target = (board_target or "").strip()
    if not target:
        return ()
    names: list[str] = []
    row = _readiness_row(target)
    if row is not None:
        for hint in row.artifacts:
            name = _basename_from_hint(hint)
            if name and _is_customer_dcentos_package(name):
                names.append(name)
    for alias in _CUSTOMER_PACKAGE_ALIASES.get(target, ()):
        if _is_customer_dcentos_package(alias):
            names.append(alias)
    # Current publication filenames come from the independently verified feed.
    # Preserve exact target spelling and this workflow's sysupgrade-tar scope;
    # signed SD/manual metadata does not invent an installer route here.
    from dcent_toolbox.core.artifact_catalog import all_pins
    for pin in all_pins():
        if (pin.url_status == "signed_channel_feed" and target in pin.board_targets
                and pin.artifact_kind == "sysupgrade-tar"
                and pin.install_route in ("first_install_and_self_update", "self_update_only")
                and _is_customer_dcentos_package(pin.filename)):
            names.append(pin.filename)
    # Never keep a harvested name whose package family disagrees with the board.
    board_family = _package_family(target)
    filtered: list[str] = []
    for name in names:
        file_family = _package_family(name)
        if board_family and file_family and board_family != file_family:
            continue
        filtered.append(name)
    return tuple(dict.fromkeys(filtered))


def _name_matches_expected(found: str, expected: str) -> bool:
    if found.lower() == expected.lower():
        return True
    if "<" in expected and ">" in expected:
        pattern = re.escape(expected)
        pattern = re.sub(r"\\<[^>]+\\>", r".+", pattern)
        return re.fullmatch(pattern, found, flags=re.IGNORECASE) is not None
    return False


def _iter_candidate_files(roots: Iterable[Path]) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        try:
            resolved = root.expanduser().resolve()
        except OSError:
            continue
        if not resolved.is_dir():
            continue
        stack: list[tuple[Path, int]] = [(resolved, 0)]
        while stack and len(found) < _MAX_WALK_FILES:
            current, depth = stack.pop()
            try:
                entries = list(current.iterdir())
            except OSError:
                continue
            for entry in entries:
                if len(found) >= _MAX_WALK_FILES:
                    break
                name = entry.name
                if name.startswith(".") or name in _SKIP_DIR_NAMES:
                    continue
                try:
                    if entry.is_dir():
                        if depth < _MAX_WALK_DEPTH:
                            stack.append((entry, depth + 1))
                        continue
                    if not entry.is_file():
                        continue
                except OSError:
                    continue
                key = str(entry)
                if key in seen:
                    continue
                seen.add(key)
                found.append(entry)
    return found


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def default_search_roots(
    extra: Iterable[str | Path] | None = None,
) -> tuple[Path, ...]:
    roots: list[Path] = []
    for env_name in _ENV_SEARCH_DIRS:
        raw = (os.environ.get(env_name) or "").strip()
        if raw:
            roots.append(Path(raw))
    if extra:
        for item in extra:
            text = str(item).strip()
            if text:
                roots.append(Path(text))
    return tuple(dict.fromkeys(roots))


@dataclass(frozen=True)
class ArtifactLocateResult:
    """One plan-only artifact decision for a single miner identity."""

    status: str
    board_target: str
    board_family: str
    expected_filenames: tuple[str, ...]
    search_roots: tuple[str, ...]
    matches: tuple[dict[str, str], ...] = ()
    refused: tuple[dict[str, str], ...] = ()
    next_action: str = ""
    reason: str = ""
    execution_allowed: bool = False
    fetch: bool = False
    destructive: bool = False
    customer_writable: Optional[bool] = None
    capability_status: str = ""
    signature_status: str = "not_verified"
    match_kind: str = "filename"
    capability: DeviceCapabilityProfile | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "board_target": self.board_target,
            "board_family": self.board_family,
            "expected_filenames": list(self.expected_filenames),
            "search_roots": list(self.search_roots),
            "matches": [dict(item) for item in self.matches],
            "refused": [dict(item) for item in self.refused],
            "next_action": self.next_action,
            "reason": self.reason,
            "execution_allowed": False,
            "fetch": False,
            "destructive": False,
            "customer_writable": self.customer_writable,
            "capability_status": self.capability_status,
            "signature_status": self.signature_status,
            "match_kind": self.match_kind,
        }


def _observe_command(obs: DeviceObservation | None) -> str:
    ip = (obs.ip if obs is not None else "") or "<miner-ip>"
    return f"dcent fingerprint {ip}"


def locate_signed_artifact(
    obs: DeviceObservation | None = None,
    *,
    profile: DeviceCapabilityProfile | None = None,
    search_roots: Iterable[str | Path] | None = None,
) -> ArtifactLocateResult:
    """Name or find the signed package for a fail-closed capability profile."""

    if profile is None:
        if obs is None:
            raise ValueError("locate_signed_artifact requires observations or a profile")
        profile = build_capability_profile(obs)

    roots = default_search_roots(search_roots)
    root_text = tuple(str(path) for path in roots)
    status = profile.status
    board = profile.board_target or ""
    family = profile.board_family or ""
    writable = profile.customer_writable

    if status == STATUS_AMBIGUOUS or (
        not board and profile.candidate_board_targets
    ):
        candidates = ", ".join(profile.candidate_board_targets[:6]) or "multiple families"
        return ArtifactLocateResult(
            status=ARTIFACT_STATUS_AMBIGUOUS,
            board_target="",
            board_family=family,
            expected_filenames=(),
            search_roots=root_text,
            next_action=_observe_command(obs),
            reason=(
                "Control board is not unique; refusing to name one signed package "
                f"(candidates: {candidates})."
            ),
            customer_writable=writable,
            capability_status=status,
            capability=profile,
        )

    if status == STATUS_INCOMPLETE or not board:
        return ArtifactLocateResult(
            status=ARTIFACT_STATUS_INCOMPLETE,
            board_target="",
            board_family=family,
            expected_filenames=(),
            search_roots=root_text,
            next_action=_observe_command(obs),
            reason="Not enough identity to name a signed DCENT_OS package.",
            customer_writable=writable,
            capability_status=status,
            capability=profile,
        )

    expected = expected_filenames_for_board(board)
    package_board = canonical_install_policy_target(board)
    board_bucket = _sku_bucket(board)
    matches: list[dict[str, str]] = []
    published_matches: list[dict[str, str]] = []
    refused: list[dict[str, str]] = []
    if roots:
        for path in _iter_candidate_files(roots):
            name = path.name
            file_bucket = _sku_bucket(name)
            file_family = _package_family(name)
            board_fam = _package_family(board) or family
            if file_bucket in {"s19k", "s21", "s21pro", "s21xp"} and file_bucket != board_bucket:
                refused.append(
                    {
                        "path": str(path),
                        "filename": name,
                        "reason": (
                            f"refused {file_bucket} artifact for {board or 'unknown board'}; "
                            "S19k Pro is not S21"
                        ),
                    }
                )
                continue
            if file_family and board_fam and file_family != board_fam:
                refused.append(
                    {
                        "path": str(path),
                        "filename": name,
                        "reason": (
                            f"refused {file_family} artifact for {board} "
                            f"({board_fam}); control-board family must match"
                        ),
                    }
                )
                continue
            published_pair = published_sysupgrade_target(name) == package_board and has_published_sysupgrade_pair(path)
            if not published_pair and not any(_name_matches_expected(name, exp) for exp in expected):
                continue
            try:
                size = path.stat().st_size
                if published_pair and (path.is_symlink() or not 0 < size <= MAX_INSTALL_ARCHIVE_SIZE):
                    continue
                digest = _sha256_file(path)
            except OSError:
                continue
            match = {"path": str(path), "filename": name, "sha256": digest, "bytes": str(size)}
            if published_pair:
                match["detached_release_pair"] = "present"
            (published_matches if published_pair else matches).append(match)

    if published_matches:
        expected = tuple(dict.fromkeys((*expected, *(item["filename"] for item in published_matches))))
        matches = published_matches + matches
    if len(published_matches) > 1:
        return ArtifactLocateResult(
            status=ARTIFACT_STATUS_AMBIGUOUS, board_target=board, board_family=family,
            expected_filenames=expected, search_roots=root_text, matches=tuple(matches),
            refused=tuple(refused), next_action="dcent package inspect <exact-archive.tar>",
            reason="Multiple published archive pairs match this exact board. Select the intended archive.",
            customer_writable=writable, capability_status=status, capability=profile,
        )

    if matches:
        first = matches[0]["path"]
        inspect = f"dcent package inspect {shlex.quote(first)}"
        reason = f"Local file matches the expected {board} package name."
        if is_s19k_board_target(board):
            reason += " S19k remains lab-only; inspect does not authorize a write."
        return ArtifactLocateResult(
            status=ARTIFACT_STATUS_FOUND,
            board_target=board,
            board_family=family,
            expected_filenames=expected,
            search_roots=root_text,
            matches=tuple(matches),
            refused=tuple(refused),
            next_action=inspect,
            reason=reason,
            customer_writable=writable,
            capability_status=status,
            capability=profile,
        )

    if not expected:
        reason = (
            f"{board} has no named signed customer package in the readiness matrix."
        )
        if refused:
            reason += f" Refused {len(refused)} wrong-family file(s) in the search path."
        return ArtifactLocateResult(
            status=ARTIFACT_STATUS_UNSUPPORTED,
            board_target=board,
            board_family=family,
            expected_filenames=(),
            search_roots=root_text,
            refused=tuple(refused),
            next_action=f"dcent fingerprint {((obs.ip if obs is not None else '') or '<miner-ip>')}",
            reason=reason,
            customer_writable=writable,
            capability_status=status,
            capability=profile,
        )

    named = ", ".join(expected[:4])
    inspect_hint = f"dcent package inspect <path-to-{expected[0]}>"
    reason = (
        f"No local file named for {board}. Expected one of: {named}."
    )
    if is_s19k_board_target(board):
        reason += " Do not substitute an S21 package."
    if refused:
        reason += f" Refused {len(refused)} wrong-family file(s) in the search path."
    return ArtifactLocateResult(
        status=ARTIFACT_STATUS_MISSING,
        board_target=board,
        board_family=family,
        expected_filenames=expected,
        search_roots=root_text,
        refused=tuple(refused),
        next_action=inspect_hint,
        reason=reason,
        customer_writable=writable,
        capability_status=status,
        capability=profile,
    )


def locate_signed_artifact_from_mapping(
    raw: Mapping[str, Any],
    *,
    search_roots: Iterable[str | Path] | None = None,
) -> ArtifactLocateResult:
    obs = observations_from_mapping(raw)
    return locate_signed_artifact(obs, search_roots=search_roots)


__all__ = [
    "ARTIFACT_STATUS_FOUND",
    "ARTIFACT_STATUS_MISSING",
    "ARTIFACT_STATUS_AMBIGUOUS",
    "ARTIFACT_STATUS_INCOMPLETE",
    "ARTIFACT_STATUS_UNSUPPORTED",
    "ArtifactLocateResult",
    "default_search_roots",
    "expected_filenames_for_board",
    "locate_signed_artifact",
    "locate_signed_artifact_from_mapping",
]
