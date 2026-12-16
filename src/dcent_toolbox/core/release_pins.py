# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Schema-validated DCENT_OS release pins and superseded-digest registry (WP-36).

Loads packaged ``data/release_pins_0110.json`` (or WP-30 ``--emit-toolbox-pins``
output) with strict duplicate-key and hex-digest checks. Keeps:

* signed published release pins (populated at commit D from WP-30's emitter),
* reviewed historical 0.10.0 development evidence (distinct evidence class), and
* superseded Drop-1 digests requiring explicit ``--historical-recovery`` on write

strictly separate and deterministically queryable without optional dependencies.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from dcent_toolbox.core.release_trust import (
    CURRENT_RELEASE_PUBKEY_HEX,
    HISTORICAL_XIL_PUBKEY_HEX,
)

PROFILE = "dcent-toolbox.release-pins/v1"
SCHEMA_VERSION = 1
HISTORICAL_RECOVERY_FLAG = "--historical-recovery"
DEFAULT_PINS_PATH = Path(__file__).resolve().parent.parent / "data" / "release_pins_0110.json"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
_ARTIFACT_KINDS = frozenset(("sysupgrade-tar", "native-sd-image", "sd-payload-tar", "cv1835-overlay-cpio"))
_HISTORICAL_EVIDENCE_CLASSES = frozenset((
    "model_idle_startup_and_management",
    "published_drop1_signed_artifact",
    "historical_development_artifact",
))


class ReleasePinError(ValueError):
    """Raised when a release pin document is malformed, duplicate, or ambiguous."""


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ReleasePinError(message)


def _strict_json_loads(raw: bytes | str) -> dict[str, Any]:
    def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ReleasePinError(f"duplicate JSON key in release pins: {key!r}")
            out[key] = value
        return out

    try:
        text = raw.decode("utf-8", errors="strict") if isinstance(raw, bytes) else raw
        doc = json.loads(text, object_pairs_hook=_unique)
    except (ValueError, UnicodeError) as exc:
        raise ReleasePinError(f"malformed release pins JSON: {exc}") from exc
    _need(isinstance(doc, dict), "release pins document must be a JSON object")
    return doc


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


@dataclass(frozen=True)
class ReleasePin:
    """One exact authenticated published release artifact pin."""

    board_target: str
    version: str
    artifact_kind: str
    install_route: str
    hardware_recipe: str
    sha256: str
    path: str
    size: int
    source_commit: str
    producer: str = ""
    install_mode: str = ""
    url: str = ""
    signer_key_hex: str = CURRENT_RELEASE_PUBKEY_HEX
    evidence_class: str = "signed_published_release"
    companions: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def identity_tuple(self) -> tuple[str, str, str, str, str]:
        return (
            self.board_target,
            self.install_route,
            self.hardware_recipe,
            self.version,
            self.artifact_kind,
        )


@dataclass(frozen=True)
class HistoricalDevelopmentPin:
    """Historical development-model qualification record (distinct from signed 0.11.0)."""

    board_target: str
    version: str
    artifact_kind: str
    hardware_recipe: str
    sha256: str
    evidence_class: str
    qualifying_source: str


@dataclass(frozen=True)
class SupersededDigest:
    """Digest-bound superseded Drop-1 artifact requiring ``--historical-recovery``."""

    board_target: str
    artifact_kind: str
    release_version: str
    sha256: str
    signer_key_hex: str
    reason: str
    warning: str
    erratum: str
    historical_recovery_flag: str = HISTORICAL_RECOVERY_FLAG
    evidence_scope: str = ""
    early_init_exit_code: int | None = None
    startup_stop: str | None = None
    successor_version: str | None = None
    successor_sha256: str | None = None
    successor_scope: str | None = None

    def refusal_message(self) -> str:
        return (
            f"Refused superseded {self.release_version} artifact for {self.board_target} "
            f"(sha256={self.sha256[:12]}...): {self.warning} "
            f"Erratum: {self.erratum}. "
            f"Pass {self.historical_recovery_flag} only if you intentionally require "
            "this superseded historical image."
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "board_target": self.board_target,
            "artifact_kind": self.artifact_kind,
            "release_version": self.release_version,
            "sha256": self.sha256,
            "signer_key_hex": self.signer_key_hex,
            "reason": self.reason,
            "warning": self.warning,
            "erratum": self.erratum,
            "historical_recovery_flag": self.historical_recovery_flag,
            "evidence_scope": self.evidence_scope,
            "early_init_exit_code": self.early_init_exit_code,
            "startup_stop": self.startup_stop,
            "successor_version": self.successor_version,
            "successor_sha256": self.successor_sha256,
            "successor_scope": self.successor_scope,
        }


@dataclass(frozen=True)
class ReleasePinTable:
    """Validated collection of release pins, historical records, and superseded digests."""

    release_version: str
    release_state: str
    public_key_hex: str
    source_commit: str | None
    pins: tuple[ReleasePin, ...]
    historical_development_pins: tuple[HistoricalDevelopmentPin, ...]
    superseded_digests: tuple[SupersededDigest, ...]
    _pins_by_sha: dict[str, ReleasePin] = field(repr=False)
    _superseded_by_sha: dict[str, SupersededDigest] = field(repr=False)
    _dev_by_target: dict[str, HistoricalDevelopmentPin] = field(repr=False)

    def lookup_superseded(self, sha256: str) -> SupersededDigest | None:
        if not isinstance(sha256, str):
            return None
        return self._superseded_by_sha.get(sha256.strip().lower())

    def lookup_by_sha256(self, sha256: str) -> ReleasePin | None:
        if not isinstance(sha256, str):
            return None
        return self._pins_by_sha.get(sha256.strip().lower())

    def lookup_pin(
        self,
        *,
        sha256: str | None = None,
        board_target: str | None = None,
        artifact_kind: str | None = None,
        hardware_recipe: str | None = None,
        version: str | None = None,
        install_route: str | None = None,
    ) -> ReleasePin | None:
        matches: list[ReleasePin] = []
        norm_sha = sha256.strip().lower() if isinstance(sha256, str) and sha256.strip() else None
        for pin in self.pins:
            if norm_sha is not None and pin.sha256 != norm_sha:
                continue
            if board_target is not None and pin.board_target != board_target:
                continue
            if artifact_kind is not None and pin.artifact_kind != artifact_kind:
                continue
            if hardware_recipe is not None and pin.hardware_recipe != hardware_recipe:
                continue
            if version is not None and pin.version != version:
                continue
            if install_route is not None and pin.install_route != install_route:
                continue
            matches.append(pin)
        if not matches:
            return None
        if len(matches) > 1:
            names = ", ".join(sorted(m.path for m in matches))
            raise ReleasePinError(
                f"ambiguous release pin match ({len(matches)} candidates): {names}"
            )
        return matches[0]

    def lookup_development_successor(self, board_target: str) -> HistoricalDevelopmentPin | None:
        return self._dev_by_target.get(board_target)

    def has_signed_release_pins(self, version: str | None = None) -> bool:
        if version is None:
            return bool(self.pins)
        return any(pin.version == version for pin in self.pins)


def _parse_release_pin(row: Any, default_key_hex: str) -> ReleasePin:
    _need(isinstance(row, dict), "release pin row must be an object")
    for key in ("board_target", "version", "artifact_kind", "install_route", "hardware_recipe", "sha256", "path"):
        _need(isinstance(row.get(key), str) and bool(row[key].strip()), f"release pin missing {key}")
    _need(row["artifact_kind"] in _ARTIFACT_KINDS, f"unsupported artifact_kind: {row['artifact_kind']!r}")
    sha = row["sha256"].strip().lower()
    _need(_is_sha256(sha), f"invalid pin sha256: {row['sha256']!r}")
    size = row.get("size")
    _need(type(size) is int and size > 0, f"invalid pin size for {row['path']!r}")
    commit = row.get("source_commit") or ""
    _need(isinstance(commit, str) and bool(_COMMIT_RE.fullmatch(commit)), f"invalid source_commit for {row['path']!r}")
    signer = (row.get("signer_key_hex") or default_key_hex).strip().lower()
    _need(_is_sha256(signer), f"invalid signer_key_hex for {row['path']!r}")
    companions_raw = row.get("companions") or []
    _need(isinstance(companions_raw, list), f"companions must be a list for {row['path']!r}")
    return ReleasePin(
        board_target=row["board_target"].strip(),
        version=row["version"].strip(),
        artifact_kind=row["artifact_kind"].strip(),
        install_route=row["install_route"].strip(),
        hardware_recipe=row["hardware_recipe"].strip(),
        sha256=sha,
        path=row["path"].strip(),
        size=size,
        source_commit=commit,
        producer=str(row.get("producer") or "").strip(),
        install_mode=str(row.get("install_mode") or "").strip(),
        url=str(row.get("url") or "").strip(),
        signer_key_hex=signer,
        evidence_class=str(row.get("evidence_class") or "signed_published_release").strip(),
        companions=tuple(companions_raw),
    )


def _parse_historical_dev_pin(row: Any) -> HistoricalDevelopmentPin:
    _need(isinstance(row, dict), "historical development pin must be an object")
    for key in ("board_target", "version", "artifact_kind", "hardware_recipe", "sha256", "evidence_class", "qualifying_source"):
        _need(isinstance(row.get(key), str) and bool(row[key].strip()), f"historical pin missing {key}")
    _need(row["artifact_kind"] in _ARTIFACT_KINDS, f"unsupported historical artifact_kind: {row['artifact_kind']!r}")
    _need(row["evidence_class"] in _HISTORICAL_EVIDENCE_CLASSES, f"unsupported evidence_class: {row['evidence_class']!r}")
    sha = row["sha256"].strip().lower()
    _need(_is_sha256(sha), f"invalid historical pin sha256: {row['sha256']!r}")
    return HistoricalDevelopmentPin(
        board_target=row["board_target"].strip(),
        version=row["version"].strip(),
        artifact_kind=row["artifact_kind"].strip(),
        hardware_recipe=row["hardware_recipe"].strip(),
        sha256=sha,
        evidence_class=row["evidence_class"].strip(),
        qualifying_source=row["qualifying_source"].strip(),
    )


def _parse_superseded(row: Any) -> SupersededDigest:
    _need(isinstance(row, dict), "superseded digest row must be an object")
    for key in ("board_target", "artifact_kind", "release_version", "sha256", "signer_key_hex", "reason", "warning", "erratum"):
        _need(isinstance(row.get(key), str) and bool(row[key].strip()), f"superseded digest missing {key}")
    _need(row["artifact_kind"] in _ARTIFACT_KINDS, f"unsupported superseded artifact_kind: {row['artifact_kind']!r}")
    sha = row["sha256"].strip().lower()
    signer = row["signer_key_hex"].strip().lower()
    _need(_is_sha256(sha), f"invalid superseded sha256: {row['sha256']!r}")
    _need(_is_sha256(signer), f"invalid superseded signer_key_hex: {row['signer_key_hex']!r}")
    succ_sha = row.get("successor_sha256")
    if succ_sha is not None:
        _need(_is_sha256(succ_sha), f"invalid successor_sha256 for {row['board_target']!r}")
    exit_code = row.get("early_init_exit_code")
    if exit_code is not None:
        _need(type(exit_code) is int, f"early_init_exit_code must be int or null for {row['board_target']!r}")
    flag = row.get("historical_recovery_flag") or HISTORICAL_RECOVERY_FLAG
    _need(flag == HISTORICAL_RECOVERY_FLAG, f"superseded recovery flag must be {HISTORICAL_RECOVERY_FLAG}")
    return SupersededDigest(
        board_target=row["board_target"].strip(),
        artifact_kind=row["artifact_kind"].strip(),
        release_version=row["release_version"].strip(),
        sha256=sha,
        signer_key_hex=signer,
        reason=row["reason"].strip(),
        warning=row["warning"].strip(),
        erratum=row["erratum"].strip(),
        historical_recovery_flag=flag,
        evidence_scope=str(row.get("evidence_scope") or "").strip(),
        early_init_exit_code=exit_code,
        startup_stop=row.get("startup_stop"),
        successor_version=row.get("successor_version"),
        successor_sha256=succ_sha.lower() if isinstance(succ_sha, str) else None,
        successor_scope=row.get("successor_scope"),
    )


def parse_release_pins_document(doc: dict[str, Any]) -> ReleasePinTable:
    """Validate and construct a :class:`ReleasePinTable` from a parsed dict.

    Accepts both the packaged ``dcent-toolbox.release-pins/v1`` format and raw
    WP-30 ``--emit-toolbox-pins`` documents (``version``, ``source_commit``,
    ``public_key_hex``, ``pins``).
    """
    _need(isinstance(doc, dict), "release pins document must be a JSON object")
    if "profile" in doc or "schema_version" in doc:
        _need(doc.get("schema_version") == SCHEMA_VERSION, f"unsupported schema_version: {doc.get('schema_version')!r}")
        _need(doc.get("profile") == PROFILE, f"unsupported release pins profile: {doc.get('profile')!r}")
        release_version = doc.get("release_version")
        _need(isinstance(release_version, str) and bool(release_version.strip()), "missing release_version")
        release_state = str(doc.get("release_state") or "signed_release")
        pubkey = doc.get("public_key_hex")
        _need(_is_sha256(pubkey), "invalid public_key_hex")
        legacy_key = doc.get("legacy_verify_only_key_hex")
        if legacy_key is not None:
            _need(
                _is_sha256(legacy_key) and legacy_key.lower() == HISTORICAL_XIL_PUBKEY_HEX,
                "legacy_verify_only_key_hex disagrees with release_trust",
            )
        source_commit = doc.get("source_commit")
        if source_commit is not None:
            _need(isinstance(source_commit, str) and bool(_COMMIT_RE.fullmatch(source_commit)), "invalid source_commit")
    else:
        # Raw WP-30 --emit-toolbox-pins format
        _need(
            {"version", "source_commit", "public_key_hex", "pins"} <= set(doc),
            "unrecognized release pin document schema",
        )
        release_version = doc["version"]
        _need(isinstance(release_version, str) and bool(release_version.strip()), "missing version")
        release_state = "emitted_signed_release"
        pubkey = doc["public_key_hex"]
        _need(_is_sha256(pubkey), "invalid public_key_hex")
        source_commit = doc["source_commit"]
        _need(isinstance(source_commit, str) and bool(_COMMIT_RE.fullmatch(source_commit)), "invalid source_commit")

    raw_pins = doc.get("pins")
    _need(isinstance(raw_pins, list), "pins must be a list")
    pins: list[ReleasePin] = []
    seen_tuples: set[tuple[str, str, str, str, str]] = set()
    pins_by_sha: dict[str, ReleasePin] = {}
    for row in raw_pins:
        pin = _parse_release_pin(row, pubkey)
        ident = pin.identity_tuple()
        _need(ident not in seen_tuples, f"duplicate release pin tuple: {ident}")
        _need(pin.sha256 not in pins_by_sha, f"duplicate release pin sha256: {pin.sha256}")
        seen_tuples.add(ident)
        pins_by_sha[pin.sha256] = pin
        pins.append(pin)

    raw_hist = doc.get("historical_development_pins") or []
    _need(isinstance(raw_hist, list), "historical_development_pins must be a list")
    hist_pins: list[HistoricalDevelopmentPin] = []
    dev_by_target: dict[str, HistoricalDevelopmentPin] = {}
    for row in raw_hist:
        hp = _parse_historical_dev_pin(row)
        _need(hp.board_target not in dev_by_target, f"duplicate historical dev target: {hp.board_target}")
        dev_by_target[hp.board_target] = hp
        hist_pins.append(hp)

    raw_sup = doc.get("superseded_digests") or []
    _need(isinstance(raw_sup, list), "superseded_digests must be a list")
    sup_list: list[SupersededDigest] = []
    sup_by_sha: dict[str, SupersededDigest] = {}
    for row in raw_sup:
        sup = _parse_superseded(row)
        _need(sup.sha256 not in sup_by_sha, f"duplicate superseded digest: {sup.sha256}")
        _need(sup.sha256 not in pins_by_sha, f"superseded digest cannot also be an active pin: {sup.sha256}")
        sup_by_sha[sup.sha256] = sup
        sup_list.append(sup)

    return ReleasePinTable(
        release_version=release_version.strip(),
        release_state=release_state,
        public_key_hex=pubkey.lower(),
        source_commit=source_commit,
        pins=tuple(pins),
        historical_development_pins=tuple(hist_pins),
        superseded_digests=tuple(sup_list),
        _pins_by_sha=pins_by_sha,
        _superseded_by_sha=sup_by_sha,
        _dev_by_target=dev_by_target,
    )


@lru_cache(maxsize=8)
def _load_cached(resolved_path: str) -> ReleasePinTable:
    path = Path(resolved_path)
    _need(path.is_file() and not path.is_symlink(), f"release pins file missing: {path}")
    return parse_release_pins_document(_strict_json_loads(path.read_bytes()))


def load_release_pins(path: Path | str | None = None) -> ReleasePinTable:
    """Load and schema-validate the packaged or specified release pin table."""
    target = Path(path) if path is not None else DEFAULT_PINS_PATH
    if path is None:
        return _load_cached(str(target.resolve()))
    _need(target.is_file() and not target.is_symlink(), f"release pins file missing: {target}")
    return parse_release_pins_document(_strict_json_loads(target.read_bytes()))


def lookup_superseded_digest(
    sha256: str,
    *,
    table: ReleasePinTable | None = None,
) -> SupersededDigest | None:
    """Return the superseded Drop-1 record for *sha256*, or None if not superseded."""
    pin_table = table if table is not None else load_release_pins()
    return pin_table.lookup_superseded(sha256)


def lookup_release_pin(
    *,
    sha256: str | None = None,
    board_target: str | None = None,
    artifact_kind: str | None = None,
    hardware_recipe: str | None = None,
    version: str | None = None,
    install_route: str | None = None,
    table: ReleasePinTable | None = None,
) -> ReleasePin | None:
    """Deterministic lookup against active signed release pins."""
    pin_table = table if table is not None else load_release_pins()
    return pin_table.lookup_pin(
        sha256=sha256,
        board_target=board_target,
        artifact_kind=artifact_kind,
        hardware_recipe=hardware_recipe,
        version=version,
        install_route=install_route,
    )


def lookup_development_successor(
    board_target: str,
    *,
    table: ReleasePinTable | None = None,
) -> HistoricalDevelopmentPin | None:
    """Return historical 0.10.0 model-qualified development successor evidence."""
    pin_table = table if table is not None else load_release_pins()
    return pin_table.lookup_development_successor(board_target)


def merge_emitted_pins(baseline_doc: dict[str, Any], emitted_doc: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge WP-30 ``--emit-toolbox-pins`` output into the baseline schema."""
    parse_release_pins_document(baseline_doc)
    emitted_table = parse_release_pins_document(emitted_doc)
    _need(bool(emitted_table.pins), "emitted pins document contains zero signed pins")
    merged = dict(baseline_doc)
    merged["release_version"] = emitted_table.release_version
    merged["release_state"] = "signed_release_locked"
    merged["source_commit"] = emitted_table.source_commit
    merged["public_key_hex"] = emitted_table.public_key_hex
    merged["pins"] = sorted(
        list(emitted_doc["pins"]),
        key=lambda row: (row["board_target"], row["install_route"], row["hardware_recipe"], row["path"]),
    )
    # Re-validate combined document to guarantee zero collisions with superseded digests.
    parse_release_pins_document(merged)
    return merged
