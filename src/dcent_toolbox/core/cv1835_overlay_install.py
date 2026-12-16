"""CV1835 persistent-overlay install rail — authoring + offline rehearsal.

Composes :mod:`dcent_toolbox.core.cv_overlay_package`'s minerfs startup
payload with per-target admission facts and emits the ordered on-device
INSTALL PLAN: read+verify p3 → stage a verified backup on persistent
storage → write the merged minerfs image → readback-verify → the revert
path (restore the backup). EXECUTION IS DENIED BY CONSTRUCTION — this
module performs no device I/O and stamps
``authorizes_execution: false``; the cv1835 promotion gate (evidence-only
board posture, CV1835_STATUS law) plus the stock-booted-unit NO case of
the trust-anchor verdict (6822c0fb1) stay in front of any real write.

Platform ground truth (round-5 CVITEK-DONOR-RE §1, held stock
sd2nand ``f9e73a4a…3b22d``): the stock CV1835 root filesystem is an
INITRAMFS — u-boot reads the whole 32 MiB ``minerfs`` CPIO reservoir from
GPT p3 (first LBA 0xa800, 65,536 sectors) every boot, ``rdinit=/init``.
The persistent-overlay route therefore writes p3 ONLY, never p1/p2/p4/p5/
p6/p7, and carries a verified pre-image backup because the platform has
NO auto-revert ladder: ``cvi_verify`` failure is a deliberate infinite
hang (§1.3), so a failed new boot recovers by serial/SD or by restoring
p3 from the backup this plan mandates.
"""

from __future__ import annotations

import gzip
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from dcent_toolbox.core.cv_overlay_package import (
    MINERFS_STARTUP_ENTRY,
    STOCK_PARTITIONS,
    build_cv_minerfs_startup_payload,
)

__all__ = [
    "CV1835_INSTALL_TARGETS",
    "Cv1835TargetFacts",
    "Cv1835InstallPlanError",
    "Cv1835InstallPlan",
    "InstallStep",
    "MINERFS_PARTITION_CAPACITY_BYTES",
    "plan_cv1835_overlay_install",
    "rehearse_cv1835_overlay_install",
]

# GPT p3 (minerfs) capacity from the held stock manifest: 65,536 sectors
# × 512 B = exactly 32 MiB (CVITEK-DONOR-RE §1.2; u-boot env
# minerfs_PART_OFFSET/SIZE 0xa800/0x10000 agrees).
MINERFS_PARTITION_CAPACITY_BYTES = 32 * 1024 * 1024

_BACKUP_DIR = "/nvdata/dcent-cv-overlay-backup"
_P3_NODE = STOCK_PARTITIONS["rootfs_ramdisk_image"]


class Cv1835InstallPlanError(Exception):
    """Refusal from the CV1835 install-rail admission or plan law."""


@dataclass(frozen=True)
class Cv1835TargetFacts:
    """Per-cell admission facts (desk authoring tier; install stays denied)."""

    board_target: str
    """REGISTERED board_target exactly, or ``""`` when the registry row does
    not exist yet — a ``-facts`` label here would defeat the refusal law."""

    held_cv_evidence: str
    """Citation of the held CV artifact that makes this cell a real serve."""

    vendor_cell: str
    """The vendor- or competitor-served (model, controller) cell this row
    closes toward. The five VNish-era rows name competitor overlay cells;
    a Bitmain-stock-rail row (u3s19xpplush, 2026-11-06) names Bitmain's
    own stock rail — no competitor package exists for that model."""

    capacity_bytes: int = MINERFS_PARTITION_CAPACITY_BYTES

    @property
    def authoring_admitted(self) -> bool:
        # Facts rows with no registered target are evidence-only: the rail
        # refuses to plan against them until the row exists (fail-closed,
        # never a silent alias onto another cv1835 board).
        return bool(self.board_target)


# The five round-4/5 VNish-evidence CV cells (VR-01 backlog; PARITY-MATRIX
# L-J) plus the round-5 Bitmain-stock-rail cell. Every row is
# AUTHORING-ADMITTED (desk build + rehearsal) and INSTALL-DENIED (the
# cv1835 promotion gate owns that flip); rows without a registered
# board_target additionally refuse planning.
CV1835_INSTALL_TARGETS: Mapping[str, Cv1835TargetFacts] = {
    "cv1835-s19jpro": Cv1835TargetFacts(
        board_target="cv1835-s19jpro",
        held_cv_evidence=(
            "research/firmware-archive/"
            "awesome-s19jpro-cv-nand-v1.2.6-install.tar.gz (held VNish CV "
            "install; eMMC overlay rail)"
        ),
        vendor_cell="S19j Pro / CV controller",
    ),
    "cv1835-s19kpro": Cv1835TargetFacts(
        board_target="cv1835-s19kpro",  # registered 2026-11-05 (CV rail wave 2)
        held_cv_evidence=(
            "research/firmware-archive/"
            "awesome-s19kpro-cv-nand-v1.2.6-install.tar.gz + the platform "
            "ground-truth donor rea-cv-stock-20261030/"
            "stock-s19kpro-cv-sd2nand.tar.gz sha256 f9e73a4a..3b22d "
            "(GPT/boot law pinned from THIS artifact)"
        ),
        vendor_cell="S19k Pro / CV controller",
    ),
    "cv1835-s19xp": Cv1835TargetFacts(
        board_target="cv1835-s19xp",  # registered 2026-11-05 (CV rail wave 2b)
        held_cv_evidence=(
            "research/firmware-archive/"
            "awesome-s19xp-cv-nand-v1.2.7-install.tar.gz (held)"
        ),
        vendor_cell="S19 XP / CV controller",
    ),
    "cv1835-t21": Cv1835TargetFacts(
        board_target="cv1835-t21",  # registered 2026-11-05 (CV rail wave 2b)
        held_cv_evidence=(
            "research/firmware-archive/"
            "awesome-t21-cv-nand-v1.2.6-install.tar.gz (held)"
        ),
        vendor_cell="T21 / CV controller",
    ),
    "cv1835-s21plus-hydro": Cv1835TargetFacts(
        board_target="cv1835-s21plus-hydro",  # registered 2026-11-05 (CV rail wave 2b)
        held_cv_evidence=(
            "research/firmware-archive/rea-cvitek-20261029/"
            "vnish-1.3.6-s21plus-hydro-cv-nand.tar.gz sha256 539af22e..dc85 "
            "(Hashcore 1.3.6 era; the round-5 donor §3)"
        ),
        vendor_cell="S21+ Hydro / CV controller",
    ),
    # The table's FIRST Bitmain-stock-rail cell (HAMMER-U3-PARITY §3.1
    # item 1, deferred from the U2L9H lane 3b9343bdd): every held-evidence
    # row above cites a VNish/awesome overlay package, but no competitor
    # package exists for the U3S19XP+H model — Bitmain's own stock IS the
    # evidence. The attribution anchor is therefore the REGISTERED
    # admission reference (cv1835_overlay_admission): p3 first member
    # f400d1d3..a841, L 8,074,161, compile_time line-2 "Antminer HHB68XXX",
    # all pinned from the held FR-1.4 BOOT.bin. The promotion gate is
    # untouched by this row: authoring-admitted, install still denied.
    "cv1835-u3s19xpplush": Cv1835TargetFacts(
        board_target="cv1835-u3s19xpplush",  # registered 2026-10-15 (wave-14 support-matrix-gate)
        held_cv_evidence=(
            "Bitmain stock rail: research/firmware-archive/"
            "acquisition-20260915/u3s19xp-plus-h/"
            "FR-1.4(251215-U3S19XP+H).bmu sha256 4418fec8..4eae (only era "
            "held; byte-identical second copy in 'Latest Bitmain FW/') — "
            "the held stock BOOT.bin the registered admission reference "
            "f400d1d3..a841 (L 8,074,161, compile_time line-2 'Antminer "
            "HHB68XXX', cv1835_overlay_admission) was pinned from; the "
            "plain-U3S19XPH sibling, not this model, is the "
            "competitor-served cell"
        ),
        vendor_cell="U3S19XP+H / CV controller (Bitmain stock rail)",
    ),
}


@dataclass(frozen=True)
class InstallStep:
    """One typed plan step; the desk rehearsal interprets exactly these."""

    kind: str  # read | verify_sha256 | backup | write | readback | sync
    device: str
    bytes_ref: str  # manifest key naming the byte image / sha this step uses
    detail: str


@dataclass(frozen=True)
class Cv1835InstallPlan:
    """An authored install plan plus its decoded-contract manifest."""

    board_key: str
    facts: Cv1835TargetFacts
    steps: tuple[InstallStep, ...]
    revert_steps: tuple[InstallStep, ...]
    manifest: Mapping[str, Any] = field(default_factory=dict)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def plan_cv1835_overlay_install(
    board_key: str,
    stock_minerfs_gz: bytes,
    *,
    replace_existing_tail: bool = False,
    expected_staged_entry_sha256: str | None = None,
) -> Cv1835InstallPlan:
    """Author the persistent-overlay install plan for one admitted cell.

    ``stock_minerfs_gz`` is an exact known p3 prefix (a compact admitted held
    gzip or a full partition capture). It identifies only its own span; a
    separate full preimage capture and digest are required before writing.
    The merged image preserves the
    stock first gzip member byte-exactly and appends the S78 startup
    member (concatenated-member law, cv_overlay_package). Planning for an
    unknown key, an unregistered facts row, or a payload that violates
    the overlay contract is a hard refusal.
    """
    facts = CV1835_INSTALL_TARGETS.get(board_key.strip().lower())
    if facts is None:
        raise Cv1835InstallPlanError(
            f"unknown CV1835 install target {board_key!r} (known: "
            f"{', '.join(sorted(CV1835_INSTALL_TARGETS))}) — never a "
            "silent alias onto another cvitek board"
        )
    if not facts.authoring_admitted:
        raise Cv1835InstallPlanError(
            f"{board_key}: evidence-only facts row (no registered "
            "board_target) — the registry row must land before this rail "
            "can plan against it"
        )
    if type(stock_minerfs_gz) is not bytes or not stock_minerfs_gz:
        raise Cv1835InstallPlanError("the exact current p3 image bytes are required")

    payload = build_cv_minerfs_startup_payload(
        stock_minerfs_gz,
        capacity_bytes=facts.capacity_bytes,
        board_target=facts.board_target,
        replace_existing_tail=replace_existing_tail,
        expected_staged_entry_sha256=expected_staged_entry_sha256,
    )

    stock_sha = _sha(stock_minerfs_gz)
    merged_sha = _sha(payload.image)
    # A compact held gzip identifies the input span, not the rest of p3.
    # The full preimage digest/name must be resolved from a verified capture
    # before any write; different suffixes must never share a backup identity.
    backup_name = f"{_BACKUP_DIR}/minerfs-p3-{{backup_image_sha256}}.bin"

    steps: tuple[InstallStep, ...] = (
        InstallStep(
            "read", _P3_NODE, "stock_image",
            f"read the full {facts.capacity_bytes} B p3 window",
        ),
        InstallStep(
            "verify_sha256", _P3_NODE, "stock_image_sha256",
            "the planning input span must match the readback exactly — a "
            "read error or changed input span aborts BEFORE any write; "
            "the full partition is separately captured and bound by backup",
        ),
        InstallStep(
            "backup", _P3_NODE, "backup_path",
            f"capture ALL {facts.capacity_bytes} B of p3, hash the full "
            f"preimage, resolve {backup_name} using that digest, and "
            "stage and byte-verify it on persistent nvdata (p7) — the "
            "platform has NO auto-revert ladder (cvi_verify failure is a "
            "deliberate hang), so this backup IS the recovery rail",
        ),
        InstallStep(
            "write", _P3_NODE, "merged_image",
            "write the merged image (stock first member preserved "
            "byte-exactly + the S78 startup member appended); p1/p2/p4/"
            "p5/p6/p7 are never touched",
        ),
        InstallStep(
            "readback", _P3_NODE, "merged_image_sha256",
            "read back the written window and require the exact merged "
            "sha256 before considering the write durable",
        ),
        InstallStep(
            "readback", _P3_NODE, "installed_image_sha256",
            "verify the full p3 window against the captured preimage with "
            "only the merged prefix replaced; bind that full digest for revert",
        ),
        InstallStep("sync", _P3_NODE, "", "sync; the reboot decision is operator-gated"),
    )
    revert_steps: tuple[InstallStep, ...] = (
        InstallStep(
            "read", _P3_NODE, "merged_image",
            "read the complete current p3 window before restoring",
        ),
        InstallStep(
            "verify_sha256", _P3_NODE, "installed_image_sha256",
            "require the full installed-window digest captured by the "
            "transaction before restoring; a changed prefix or suffix aborts",
        ),
        InstallStep(
            "write", _P3_NODE, "backup_image",
            f"restore the full verified backup {backup_name} to p3, "
            "including all bytes occupied by the appended startup member",
        ),
        InstallStep(
            "readback", _P3_NODE, "backup_image_sha256",
            "read back the whole partition and require its full preimage digest",
        ),
        InstallStep("sync", _P3_NODE, "", "sync; stock boots on the next power cycle"),
    )

    manifest: dict[str, Any] = dict(payload.manifest)
    manifest.update(
        {
            "schema": "dcentos.cv1835-overlay-install-plan.v1",
            "board_key": board_key,
            "vendor_cell": facts.vendor_cell,
            "held_cv_evidence": facts.held_cv_evidence,
            "stock_image_sha256": stock_sha,
            "stock_image_bytes": len(stock_minerfs_gz),
            "merged_image_sha256": merged_sha,
            "merged_image_bytes": len(payload.image),
            "backup_path": backup_name,
            "backup_path_is_template": True,
            "backup_scope": "full-partition-window",
            "backup_image_bytes": facts.capacity_bytes,
            "backup_digest_law": (
                "capture and verify the full p3 preimage before writing; "
                "resolve backup_image_sha256 and backup_path from those "
                "bytes, never from the compact stock_image_sha256"
            ),
            "installed_digest_law": (
                "hash the captured full preimage with only the merged prefix "
                "replaced; verify this full window after install and before revert"
            ),
            "startup_entry": MINERFS_STARTUP_ENTRY,
            "partition_capacity_bytes": facts.capacity_bytes,
            "steps": [{"kind": s.kind, "device": s.device, "bytes_ref": s.bytes_ref} for s in steps],
            "revert_steps": [{"kind": s.kind, "device": s.device, "bytes_ref": s.bytes_ref} for s in revert_steps],
            "authorizes_execution": False,
            "authorizes_device_write": False,
            "device_write_performed": False,
            "install_denied_reason": (
                "cv1835 evidence-only board posture (CV1835_STATUS law) + "
                "the trust-anchor NO case for stock-booted units "
                "(6822c0fb1) — the promotion gate owns any execution flip"
            ),
            "hardware_boot_or_mining_qualified": False,
        }
    )
    plan_obj = Cv1835InstallPlan(
        board_key=board_key,
        facts=facts,
        steps=steps,
        revert_steps=revert_steps,
        manifest=manifest,
    )
    # The rehearsal twin is always paired with the plan it was authored
    # from; carrying the exact stock image keeps the span compares honest
    # without re-reading any device.
    object.__setattr__(plan_obj, "_stock_image", stock_minerfs_gz)
    return plan_obj


def rehearse_cv1835_overlay_install(
    plan: Cv1835InstallPlan,
    fake_device: bytearray,
    merged_image: bytes,
    *,
    inject_read_corruption: bool = False,
    inject_write_corruption: bool = False,
    inject_revert_read_corruption: bool = False,
) -> dict[str, Any]:
    """Offline twin: interpret the typed steps against a file-backed p3.

    ``merged_image`` is the image this plan was authored from (its sha256
    must equal the plan's). Proves the plan's mechanics end-to-end on the
    desk: the merge lands (the S78 entry is decodable from the written
    window), the backup roundtrip restores the stock image byte-exactly,
    and the verify / readback guards trip on injected corruption. The backup
    and restored digest cover the entire actual partition, even when the
    planning input is a compact held gzip. Pure —
    no devices, no privileges, no network.
    """
    if _sha(merged_image) != plan.manifest["merged_image_sha256"]:
        raise Cv1835InstallPlanError(
            "rehearsal merged image does not match the plan manifest"
        )
    device = fake_device
    capacity = plan.facts.capacity_bytes
    if len(device) != capacity:
        raise Cv1835InstallPlanError(
            f"rehearsal device must be exactly the p3 capacity ({capacity} B)"
        )

    stock = plan._stock_image  # type: ignore[attr-defined]
    if _sha(bytes(device[: len(stock)])) != plan.manifest["stock_image_sha256"]:
        raise Cv1835InstallPlanError(
            "rehearsal device does not carry the planning stock image"
        )
    backup_slot: dict[str, bytes] = {}
    installed_image: bytes | None = None

    def run(steps: tuple[InstallStep, ...], *, corrupt_write: bool = False) -> None:
        nonlocal installed_image
        for index, step in enumerate(steps):
            if step.kind == "read":
                continue
            if step.kind == "verify_sha256":
                if step.bytes_ref == "installed_image_sha256":
                    if installed_image is None or _sha(bytes(device)) != _sha(installed_image):
                        raise Cv1835InstallPlanError(
                            f"step {index}: pre-revert full-window verify failed — "
                            "aborting before restoring any bytes"
                        )
                    continue
                # Span compare, exactly what a real dd+cmp gate does: the
                # written span is verified; the window beyond keeps prior
                # on-device content.
                observed = bytes(device[: len(stock)])
                if inject_read_corruption:
                    observed = observed[:-1] + bytes([observed[-1] ^ 0xFF])
                if _sha(observed) != plan.manifest["stock_image_sha256"]:
                    raise Cv1835InstallPlanError(
                        f"step {index}: pre-write verify failed — aborting "
                        "before any write (the intended guard)"
                    )
            elif step.kind == "backup":
                backup_slot["image"] = bytes(device)
                expected = bytearray(backup_slot["image"])
                expected[:len(merged_image)] = merged_image
                installed_image = bytes(expected)
            elif step.kind == "write":
                if step.bytes_ref == "backup_image":
                    image = backup_slot.get("image")
                    if image is None:
                        raise Cv1835InstallPlanError(
                            f"step {index}: revert write without a staged backup"
                        )
                else:
                    image = merged_image
                if corrupt_write:
                    image = image[:-1] + bytes([image[-1] ^ 0xFF])
                device[: len(image)] = image
            elif step.kind == "readback":
                if step.bytes_ref == "backup_image_sha256":
                    span, expected_sha = capacity, _sha(backup_slot["image"])
                elif step.bytes_ref == "installed_image_sha256":
                    if installed_image is None:
                        raise Cv1835InstallPlanError("full installed-window binding is absent")
                    span, expected_sha = capacity, _sha(installed_image)
                else:
                    span, expected_sha = len(merged_image), plan.manifest["merged_image_sha256"]
                if _sha(bytes(device[:span])) != expected_sha:
                    raise Cv1835InstallPlanError(
                        f"step {index}: readback mismatch — the write is NOT "
                        "durable; restore from the backup"
                    )
            elif step.kind == "sync":
                continue
            else:
                raise Cv1835InstallPlanError(f"unknown step kind {step.kind!r}")

    install_error: Cv1835InstallPlanError | None = None
    try:
        run(plan.steps, corrupt_write=inject_write_corruption)
    except Cv1835InstallPlanError as error:
        install_error = error

    written = bytes(device)
    merged_landed = (
        install_error is None
        and _sha(bytes(device[: len(merged_image)])) == plan.manifest["merged_image_sha256"]
        and _startup_entry_present(written)
    )

    revert_error: Cv1835InstallPlanError | None = None
    restored = False
    if install_error is None and not inject_read_corruption:
        try:
            if inject_revert_read_corruption:
                # A changed suffix must refuse just like a changed prefix:
                # the revert will overwrite both, so both must be attributed.
                device[-1] ^= 0xFF
            run(plan.revert_steps)
            restored = bytes(device) == backup_slot["image"]
        except Cv1835InstallPlanError as error:
            revert_error = error

    return {
        "schema": "dcentos.cv1835-overlay-install-rehearsal.v1",
        "board_key": plan.board_key,
        "install_completed": install_error is None,
        "install_error": None if install_error is None else str(install_error),
        "merged_landed": merged_landed,
        "startup_entry_present_in_written": _startup_entry_present(written),
        "backup_image_bytes": len(backup_slot.get("image", b"")),
        "backup_image_sha256": (_sha(backup_slot["image"]) if "image" in backup_slot else None),
        "installed_image_sha256": (_sha(installed_image) if installed_image is not None else None),
        "startup_entry_present_after_revert": _startup_entry_present(bytes(device)),
        "revert_completed": restored,
        "revert_error": None if revert_error is None else str(revert_error),
        "guards_tripped_as_intended": (
            (install_error is not None) == (inject_read_corruption or inject_write_corruption)
            and (revert_error is not None) == (
                inject_revert_read_corruption and install_error is None
            )
        ),
        "authorizes_execution": False,
    }


def _startup_entry_present(image: bytes) -> bool:
    """Decode concatenated gzip members and look for the S78 entry.

    A zlib stream walk (not magic-byte scanning — 0x1f8b occurs by chance
    inside deflate data): each decompressobj(31) consumes exactly one
    member and yields its unused_data tail; padding after the final
    member simply never completes a member and ends the walk.
    """
    import zlib

    decoded = bytearray()
    pending = bytes(image).lstrip(b"\x00\xff")
    for _ in range(64):  # bounded member count; a real image has two
        if not pending:
            break
        decoder = zlib.decompressobj(31)
        try:
            decoded.extend(decoder.decompress(pending, 64 * 1024 * 1024))
            if not decoder.eof:
                break  # trailing padding, not another member
            pending = decoder.unused_data.lstrip(b"\x00\xff")
        except zlib.error:
            break
    return MINERFS_STARTUP_ENTRY.encode() in bytes(decoded)
