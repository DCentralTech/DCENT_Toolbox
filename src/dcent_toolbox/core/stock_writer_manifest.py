# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Typed capsule-member manifests for the two decoded stock->DCENT_OS
stage1 writer contracts (``core/stock_nand_writer_contract.py``).

The contract's write steps say "per the capsule manifest" and the
rehearsal arms stand in synthetic member LENGTHS for it. This module is
that missing side: a sha256-pinned member table — the seam the XIL
first-install capsule builder will emit and the writer/rehearsal/lab
script will consume:

* :func:`build_writer_manifest` — hash the real capsule member files in
  a directory into a :class:`WriterManifest` (digest + size + the
  erase-rounded on-flash length + the program-derived write targets).
* :func:`load_writer_manifest` / :func:`writer_manifest_from_dict` —
  fail-closed validation of a manifest JSON: exact member set, digest
  format, erase rounding, the per-member on-flash CEILINGS (BB's bootenv
  partition is dtb-pinned to EXACTLY one erase block; the XIL dtb member
  may never reach the 0x1B00000 marker block), targets equal to the
  rehearsal program's write targets, and the safety envelope untampered.
* :func:`load_member_bytes` / :func:`verify_member_bytes` — read the
  member files back and check them against the pins (the rehearsal's
  real-bytes arm).
* :func:`emit_manifest_template` — the fill-in template the capsule
  builder produces before real members exist (loading a template fails
  closed on purpose).

Honesty rails:

* The manifest pins REAL bytes only — there is no "synthetic manifest";
  until the capsule builder ships real members the rehearsal keeps its
  synthetic lengths and says so.
* XIL flash-length ceilings ride the SYNTHETIC geometry (the stock
  partition sizes are unpinned); every XIL manifest carries the
  runtime-pin gate. BB ceilings are dtb-pinned facts.
* A manifest authorizes nothing: no device contact, no network, no
  execution — the writer executor still does not exist.

This module reads files under a directory the caller names and never
imports a transport, contacts a miner, starts a subprocess, or opens a
block device.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Optional

from dcent_toolbox.core.stock_nand_writer_contract import (
    FAMILY_BB_AM335X,
    FAMILY_XIL_ZYNQ7007,
    canonical_stock_family,
)
from dcent_toolbox.core.stock_writer_rehearsal import (
    SIM_ERASE_BLOCK,
    SYNTHETIC_XIL_SIZES,
    family_rehearsal_members,
    family_rehearsal_program,
)

__all__ = [
    "MEMBER_CEILINGS",
    "ManifestError",
    "ManifestMember",
    "WriterManifest",
    "build_writer_manifest",
    "canonical_manifest_json",
    "emit_manifest_template",
    "family_member_ceilings",
    "load_member_bytes",
    "load_writer_manifest",
    "verify_member_bytes",
    "writer_manifest_from_dict",
]

MANIFEST_KIND = "stock_writer_capsule_manifest"

_SHA256_HEX_LEN = 64


class ManifestError(RuntimeError):
    """A capsule-member manifest failed fail-closed validation."""


@dataclass(frozen=True)
class ManifestMember:
    """One pinned capsule member: the digest the writer verifies against
    and the on-flash footprint it must fit in."""

    name: str
    sha256: str
    size_bytes: int
    flash_length: int
    targets: tuple[tuple[str, int], ...]  # (partition, offset) the program writes it to
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "flash_length": self.flash_length,
            "targets": [
                {"partition": partition, "offset": offset}
                for partition, offset in self.targets
            ],
            "note": self.note,
        }


@dataclass(frozen=True)
class MemberCeiling:
    """The maximum on-flash length a member may occupy, and WHY (a pinned
    decode fact, or — for XIL — the synthetic-geometry runtime-pin gate)."""

    partition: str
    base: int
    max_flash_length: int
    reason: str


# Per-family on-flash ceilings. BB rows are dtb-pinned facts; XIL rows
# are pinned copy spacing / the marker rule / the SYNTHETIC layout end.
_XIL_MEMBER_CEILINGS = {
    "dcent-rootfs.image.gz": MemberCeiling(
        "mtd1", 0x0, 0x800000,
        "whole-partition write; the ceiling is the SYNTHETIC mtd1 size — "
        "the live partition size is a runtime-pin gate",
    ),
    "dcent-BOOT.bin": MemberCeiling(
        "mtd0", 0x0, 0x800000,
        "the three pinned copy offsets (0x0/0x800000/0x1000000) are "
        "0x800000 apart — a longer member would overrun the next copy",
    ),
    "dcent-devicetree.dtb": MemberCeiling(
        "mtd0", 0x1A00000, 0x100000,
        "the 0x1B00000 update-marker block must NEVER be touched by a "
        "DCENT member (arming it is Bitmain's signed rail, CLOSED BY KEY)",
    ),
    "dcent-uImage": MemberCeiling(
        "mtd0", 0x2000000,
        SYNTHETIC_XIL_SIZES["mtd0"] - 0x2000000,
        "ceiling is the SYNTHETIC mtd0 end (0x2200000) — the live "
        "partition size is a runtime-pin gate",
    ),
}

_BB_MEMBER_CEILINGS = {
    "dcent-nvdata-image": MemberCeiling(
        "mtd11", 0x0, 0x6000000,
        "the dtb-pinned nvdata partition is exactly 96 MiB (the "
        "transition window — the whole partition is the member's ceiling)",
    ),
    "dcent-bootenv.img": MemberCeiling(
        "mtd5", 0x0, 0x20000,
        "the dtb-pinned bootenv partition is EXACTLY one erase block — a "
        "member that rounds past 0x20000 cannot be written by this "
        "contract",
    ),
}

MEMBER_CEILINGS = {
    FAMILY_XIL_ZYNQ7007: dict(_XIL_MEMBER_CEILINGS),
    FAMILY_BB_AM335X: dict(_BB_MEMBER_CEILINGS),
}

_XIL_GATES = (
    "flash lengths are validated against the SYNTHETIC XIL geometry — "
    "pin the live /proc/mtd capture into the corpus before any bench unit",
    "the devicetree member must never reach the 0x1B00000 marker block",
)
_BB_GATES = (
    "the bootenv member must round to EXACTLY one erase block (0x20000) "
    "— the dtb-pinned bootenv partition has no second block",
)


def family_member_ceilings(family: str) -> dict[str, MemberCeiling]:
    key = canonical_stock_family(family)
    return dict(MEMBER_CEILINGS[key])


def _family_gates(key: str) -> tuple[str, ...]:
    return _BB_GATES if key == FAMILY_BB_AM335X else _XIL_GATES


def _family_layout_basis(key: str) -> str:
    return (
        "dtb-pinned (128 MiB, every offset/size exact)"
        if key == FAMILY_BB_AM335X
        else "synthetic-xil-unpinned (runtime-pin gate rides every member)"
    )


def canonical_manifest_json(payload: dict) -> str:
    """The exact string a manifest digest is taken over (sorted keys,
    compact separators — byte-stable across processes)."""

    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _program_targets(key: str) -> dict[str, tuple[tuple[str, int], ...]]:
    program = family_rehearsal_program(key)
    targets: dict[str, list[tuple[str, int]]] = {}
    for op in program:
        if op.op == "write" and op.member:
            targets.setdefault(op.member, []).append((op.partition, op.offset))
    return {name: tuple(spots) for name, spots in targets.items()}


def _sha256_hex(value: Any, what: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _SHA256_HEX_LEN
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ManifestError(f"{what}: sha256 must be 64 lowercase hex chars")
    return value


def _round_up_to_erase_block(size: int) -> int:
    return int(math.ceil(size / SIM_ERASE_BLOCK)) * SIM_ERASE_BLOCK


def _validate_member(
    key: str,
    member: ManifestMember,
    expected_targets: dict[str, tuple[tuple[str, int], ...]],
    ceilings: dict[str, MemberCeiling],
) -> None:
    if member.name not in expected_targets:
        raise ManifestError(
            f"member {member.name!r} is not written by the {key} writer "
            "program — unknown members never reach flash"
        )
    if member.size_bytes < 1:
        raise ManifestError(
            f"{member.name}: size_bytes must be >= 1 (an empty member is "
            "not a capsule member)"
        )
    expected_flash = _round_up_to_erase_block(member.size_bytes)
    if member.flash_length != expected_flash:
        raise ManifestError(
            f"{member.name}: flash_length {member.flash_length:#x} != the "
            f"erase-rounded size {expected_flash:#x} (on-flash length is "
            "derived, never hand-picked)"
        )
    if member.targets != expected_targets[member.name]:
        raise ManifestError(
            f"{member.name}: targets {member.targets} != the writer "
            f"program's {expected_targets[member.name]}"
        )
    ceiling = ceilings[member.name]
    if member.flash_length > ceiling.max_flash_length:
        raise ManifestError(
            f"{member.name}: erase-rounded length {member.flash_length:#x} "
            f"exceeds the {ceiling.partition} ceiling "
            f"{ceiling.max_flash_length:#x} — {ceiling.reason}"
        )
    if (ceiling.partition, ceiling.base) not in member.targets:
        raise ManifestError(
            f"{member.name}: ceiling anchor {ceiling.partition} "
            f"@ {ceiling.base:#x} is not among the program targets"
        )


@dataclass(frozen=True)
class WriterManifest:
    """The sha256-pinned member table for one family's stage1 write."""

    family: str
    members: tuple[ManifestMember, ...]
    source: str = "directory"
    manifest_sha256: str = ""

    @property
    def layout_basis(self) -> str:
        return _family_layout_basis(self.family)

    @property
    def gates(self) -> tuple[str, ...]:
        return _family_gates(self.family)

    def member(self, name: str) -> ManifestMember:
        for entry in self.members:
            if entry.name == name:
                return entry
        raise ManifestError(f"{self.family} manifest has no member {name!r}")

    def flash_lengths(self) -> dict[str, int]:
        return {entry.name: entry.flash_length for entry in self.members}

    def payload_digest_pins(self) -> dict[str, str]:
        return {entry.name: entry.sha256 for entry in self.members}

    def to_dict(self) -> dict:
        payload = {
            "kind": MANIFEST_KIND,
            "family": self.family,
            "source": self.source,
            "layout_basis": self.layout_basis,
            "members": [entry.to_dict() for entry in self.members],
            "gates": list(self.gates),
            "authorizes_execution": False,
            "device_contact": "none",
            "network_contact": "none",
            "live_executor": "not_built",
        }
        return {
            **payload,
            "manifest_sha256": _manifest_digest(payload),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"


def _manifest_digest(payload: dict) -> str:
    """The self-digest over the manifest contents WITHOUT the digest
    field (circular otherwise)."""

    return hashlib.sha256(
        canonical_manifest_json(
            {k: v for k, v in payload.items() if k != "manifest_sha256"}
        ).encode()
    ).hexdigest()


def _finalize(manifest: WriterManifest) -> WriterManifest:
    return replace(
        manifest, manifest_sha256=_manifest_digest(manifest.to_dict())
    )


_MANIFEST_KEYS = {
    "kind",
    "family",
    "source",
    "layout_basis",
    "members",
    "gates",
    "authorizes_execution",
    "device_contact",
    "network_contact",
    "live_executor",
    "manifest_sha256",
}


def writer_manifest_from_dict(payload: dict) -> WriterManifest:
    """Fail-closed validation of a manifest dict (a loaded JSON file or a
    test fixture): kind, family, the EXACT member set the writer program
    writes, per-member digest/rounding/ceiling/target rules, the safety
    envelope untampered, and the self-digest."""

    if not isinstance(payload, dict):
        raise ManifestError("manifest is not a JSON object")
    if payload.get("kind") != MANIFEST_KIND:
        raise ManifestError(
            f"kind {payload.get('kind')!r} != {MANIFEST_KIND!r}"
        )
    unknown_keys = sorted(set(payload) - _MANIFEST_KEYS)
    if unknown_keys:
        raise ManifestError(
            f"unknown manifest key(s) {unknown_keys} — the schema is "
            "closed (edit the builder, not the file)"
        )
    key = canonical_stock_family(payload.get("family", ""))
    ceilings = family_member_ceilings(key)
    expected_names = set(family_rehearsal_members(key))
    expected_targets = _program_targets(key)

    if payload.get("authorizes_execution") is not False:
        raise ManifestError(
            "authorizes_execution must be false — a manifest never "
            "authorizes execution"
        )
    for envelope_key in ("device_contact", "network_contact"):
        if payload.get(envelope_key) != "none":
            raise ManifestError(f"{envelope_key} must be 'none'")
    if payload.get("live_executor") != "not_built":
        raise ManifestError("live_executor must be 'not_built'")

    raw_members = payload.get("members")
    if not isinstance(raw_members, list) or not raw_members:
        raise ManifestError("members must be a non-empty list")
    seen: set[str] = set()
    members: list[ManifestMember] = []
    for raw in raw_members:
        if not isinstance(raw, dict):
            raise ManifestError("each member must be a JSON object")
        name = raw.get("name")
        if not isinstance(name, str) or not name:
            raise ManifestError("member name must be a non-empty string")
        if name in seen:
            raise ManifestError(f"member {name!r} listed twice")
        seen.add(name)
        targets: list[tuple[str, int]] = []
        for spot in raw.get("targets", []):
            if not isinstance(spot, dict):
                raise ManifestError(f"{name}: each target must be an object")
            targets.append(
                (str(spot.get("partition", "")), int(spot.get("offset", -1)))
            )
        members.append(
            ManifestMember(
                name=name,
                sha256=_sha256_hex(raw.get("sha256"), name),
                size_bytes=int(raw.get("size_bytes", 0)),
                flash_length=int(raw.get("flash_length", 0)),
                targets=tuple(targets),
                note=str(raw.get("note", "")),
            )
        )

    missing = sorted(expected_names - seen)
    unknown = sorted(seen - expected_names)
    if missing or unknown:
        raise ManifestError(
            f"{key} manifest member set drifted from the writer program: "
            f"missing {missing}, unknown {unknown}"
        )
    for member in members:
        _validate_member(key, member, expected_targets, ceilings)

    staged = _finalize(
        WriterManifest(
            family=key,
            members=tuple(members),
            source=str(payload.get("source", "directory")),
        )
    )
    stated = payload.get("manifest_sha256")
    if stated is None:
        raise ManifestError(
            "manifest_sha256 is required — a manifest without its "
            "self-digest cannot be integrity-checked"
        )
    _sha256_hex(stated, "manifest_sha256")
    if stated != staged.manifest_sha256:
        raise ManifestError(
            "manifest_sha256 does not cover the manifest contents "
            f"(stated {stated}, computed {staged.manifest_sha256}) — "
            "the file was edited after hashing or truncated"
        )
    return staged


def build_writer_manifest(family: str, members_dir: Path) -> WriterManifest:
    """Hash the real capsule member files in ``members_dir`` into a
    validated :class:`WriterManifest`. Fail-closed: a missing member file,
    an empty member, or an erase-rounded length past the family ceiling
    (e.g. a BB bootenv member bigger than one block) refuses the whole
    manifest — never a partial one."""

    key = canonical_stock_family(family)
    expected = family_rehearsal_members(key)
    if not members_dir.is_dir():
        raise ManifestError(f"{members_dir} is not a directory")

    missing = sorted(n for n in expected if not (members_dir / n).is_file())
    if missing:
        raise ManifestError(
            f"{members_dir} is missing member file(s) {missing} — the "
            f"{key} capsule must provide exactly {sorted(expected)}"
        )

    ceilings = family_member_ceilings(key)
    expected_targets = _program_targets(key)
    members: list[ManifestMember] = []
    for name in sorted(expected):
        data = (members_dir / name).read_bytes()
        size = len(data)
        if size < 1:
            raise ManifestError(f"{name} is empty — not a capsule member")
        member = ManifestMember(
            name=name,
            sha256=hashlib.sha256(data).hexdigest(),
            size_bytes=size,
            flash_length=_round_up_to_erase_block(size),
            targets=expected_targets[name],
        )
        _validate_member(key, member, expected_targets, ceilings)
        members.append(member)
    return _finalize(
        WriterManifest(family=key, members=tuple(members), source="directory")
    )


def load_writer_manifest(path: Path) -> WriterManifest:
    """Load + validate a manifest JSON file (fail-closed on any drift,
    including the self-digest)."""

    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ManifestError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ManifestError(f"{path} is not valid JSON: {exc}") from exc
    return writer_manifest_from_dict(payload)


def verify_member_bytes(
    manifest: WriterManifest, member_bytes: dict[str, bytes]
) -> None:
    """Check real member bytes against the manifest pins. Fail-closed on
    a wrong digest, an extra payload, or a missing member."""

    expected = {entry.name for entry in manifest.members}
    extra = sorted(set(member_bytes) - expected)
    if extra:
        raise ManifestError(
            f"payload set has members the manifest does not pin: {extra}"
        )
    for entry in manifest.members:
        data = member_bytes.get(entry.name)
        if data is None:
            raise ManifestError(f"missing member bytes for {entry.name}")
        digest = hashlib.sha256(data).hexdigest()
        if digest != entry.sha256:
            raise ManifestError(
                f"{entry.name}: sha256 {digest} != the manifest pin "
                f"{entry.sha256} — the file changed after the manifest "
                "was built (or the wrong capsule is in the directory)"
            )
        if len(data) != entry.size_bytes:
            raise ManifestError(
                f"{entry.name}: {len(data)} bytes != pinned "
                f"{entry.size_bytes}"
            )


def load_member_bytes(
    manifest: WriterManifest, payloads_dir: Path
) -> dict[str, bytes]:
    """Read the member files back from ``payloads_dir`` and verify them
    against the manifest pins (the rehearsal's real-bytes arm)."""

    if not payloads_dir.is_dir():
        raise ManifestError(f"{payloads_dir} is not a directory")
    member_bytes: dict[str, bytes] = {}
    for entry in manifest.members:
        path = payloads_dir / entry.name
        if not path.is_file():
            raise ManifestError(f"{payloads_dir} is missing {entry.name}")
        member_bytes[entry.name] = path.read_bytes()
    verify_member_bytes(manifest, member_bytes)
    return member_bytes


def emit_manifest_template(family: str) -> str:
    """The fill-in template the capsule builder produces before real
    members exist. Deliberately invalid as a manifest (empty digests,
    zero sizes) — loading it fails closed until every FILL ME is filled."""

    key = canonical_stock_family(family)
    expected_targets = _program_targets(key)
    members = []
    for name in sorted(family_rehearsal_members(key)):
        spots = ", ".join(
            f"{partition}@{offset:#x}" for partition, offset in expected_targets[name]
        )
        members.append(
            {
                "name": name,
                "sha256": "",
                "size_bytes": 0,
                "flash_length": 0,
                "targets": [
                    {"partition": partition, "offset": offset}
                    for partition, offset in expected_targets[name]
                ],
                "note": f"FILL ME — sha256/size of the real member (writes to {spots})",
            }
        )
    payload = {
        "kind": MANIFEST_KIND,
        "family": key,
        "source": "template",
        "layout_basis": _family_layout_basis(key),
        "members": members,
        "gates": list(_family_gates(key)),
        "authorizes_execution": False,
        "device_contact": "none",
        "network_contact": "none",
        "live_executor": "not_built",
        "manifest_sha256": None,
        "template": "fill-in — loading this file fails until every member is real",
    }
    return json.dumps(payload, indent=2) + "\n"


def rehearse_payload_provenance(
    manifest: Optional[WriterManifest], member_bytes: Optional[dict[str, bytes]]
) -> str:
    """The honest provenance label for a rehearsal run's payloads."""

    if manifest is None:
        return "synthetic_rehearsal_members"
    if member_bytes is not None:
        return "manifest_bytes_sha256_verified"
    return "manifest_lengths_synthetic_bytes"
