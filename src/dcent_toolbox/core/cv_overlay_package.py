# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV (Cvitek CV1835) stock userspace-overlay package contract + desk
builder (session 2026-08-15; desk decode on held assets only).

Decode this contract implements (held VNish 1.2.7 s19kpro-cv installer +
held stock bitmain-stock-s19jpro-20221226 CV rootfs):

* Stock CV boot is kernel+RAMDISK: ``updateporc.sh`` dd map says p1 =
  ``boot.emmc`` (kernel), p3 = ``minerfs.gz`` (compressed rootfs image),
  p4 = ``sig.bin``; the dcentos cv1835 board README corroborates via held
  GPT evidence (p2 = zero/nonzero selector minerfs/upgrade-ramfs). ``/``
  uses a VOLATILE RAM-backed root filesystem: changes to that filesystem
  are lost at a power cycle when its backing ramdisk is unchanged. The
  separately mounted persistent partitions below retain their contents.
* Persistent partitions are p5 ``/config``, p6 ``/tmp/miner``,
  p7 ``/nvdata`` (stock ``S00partition``). A full sweep of the stock init
  tree (inittab, rcS, every ``S??*`` script) finds NO entry that executes
  from persistent storage at boot. This package leaves that stock ramdisk
  unchanged and installs no persistent boot hook.
* This package's runtime overlay shape is: stage the payload on
  ``/nvdata`` (survives reboot), apply it at RUNTIME as root (stop the
  stock web+update rail, bind-mount a config redirect, extract the
  userspace overlay, start DCENT services), and RE-APPLY after every
  power cycle (SSH re-bootstrap; a fleet janitor is the scale-out shape).
* Uninstall removes this package's staged payload and reboots into the
  existing backing ramdisk. It does not restore a separately modified p3.
* Entry requires root (the local foothold second stage; the remote lane
  is ecosystem-signed-BMU-only — see stock_unlock_strategy.py).

Later binary evidence (2026-10-19, S21+ Hydro CV v1.3.6 helper SHA256
2ba96cf3…, absent from the earlier selected v1.2.7 package) establishes a
separate installer that appends a compressed newc boot hook
after p3's first gzip member. The earlier stock-init sweep cannot exclude
that mechanism. The runtime package builder remains unchanged. A separate
original offline minerfs-startup API below creates candidate archive bytes;
it grants no installation authority or observed boot/persistence proof.
Native evidence is retained in internal development notes

Clean-room discipline: no byte of the held VNish/ePIC corpus is copied
into this package. The generated scripts are our own implementation of
the decoded mechanism. Payloads are additionally scanned for foreign
markers and rejected (Unlocker2 precedent extended to VNish).

Honesty: the DCENT_OS cv1835 board is evidence-only / fail-closed (no
defconfig, refusal hooks), so the payload side of this package does not
exist yet. The builder packages an externally supplied userspace payload
dir and stamps ``authorizes_execution: false``; clearing the dcentos
promotion gate is what makes a real payload possible.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

__all__ = [
    "BOARD_TARGET_CV",
    "BOOT_SCRIPT_NAME",
    "ENTRY_SCRIPT",
    "FOREIGN_PAYLOAD_MARKERS",
    "INCUMBENT_SCAN_POLICY",
    "MANIFEST_NAME",
    "OVERLAY_PAYLOAD_NAME",
    "PERSISTENCE_MODEL",
    "PERSISTENT_ROUTE",
    "STAGE_ROOT",
    "STOCK_PARTITIONS",
    "UNINSTALL_SCRIPT",
    "CvOverlayPackage",
    "CvMinerfsStartupPayload",
    "MINERFS_STARTUP_ENTRY",
    "CvOverlayPackageError",
    "ForeignPayloadError",
    "PayloadContractError",
    "build_cv_overlay_package",
    "build_cv_minerfs_startup_payload",
    "build_cv_minerfs_startup_payload_from_cimg",
]

BOARD_TARGET_CV = "cv1835-s19jpro"
STAGE_ROOT = "/nvdata/dcentos"
PERSISTENCE_MODEL = "volatile-rootfs-runtime-overlay"
OVERLAY_PAYLOAD_NAME = "overlay.tar.gz"
MANIFEST_NAME = "manifest.json"
ENTRY_SCRIPT = "scripts/dcent_boot.sh"
UNINSTALL_SCRIPT = "scripts/dcent_uninstall.sh"
BOOT_SCRIPT_NAME = ENTRY_SCRIPT

# Additive manifest fields (CVITEK-DONOR-RE §5b naming law, wave-1 item 2):
# the persistent route this package family rides — the appended S78 newc
# member beyond p3's SIG-signed first-member span — and the incumbent-scan
# policy any executor of this route must apply first. Additive only: the
# frozen public API and the runtime-package contract are unchanged.
PERSISTENT_ROUTE = "p3-append-s78"
INCUMBENT_SCAN_POLICY = (
    "vnish incumbent -> migrate via their remove_firmware first and verify "
    "the p3 suffix erased; braiins RAM-mode incumbent -> power-cycle then "
    "re-probe; braiins PERSISTENT (efuse-burned) incumbent -> REFUSED "
    "(no first-party path may coexist with their boot0 hook)"
)

# Held-asset decode (stock updateporc.sh dd map + S00partition + dcentos
# cv1835 board GPT evidence). Names are device nodes on the stock rootfs.
STOCK_PARTITIONS: Mapping[str, str] = {
    "kernel": "/dev/mmcblk0p1",
    "selector_zero_minerfs": "/dev/mmcblk0p2",
    "rootfs_ramdisk_image": "/dev/mmcblk0p3",
    "signature": "/dev/mmcblk0p4",
    "config_persistent": "/dev/mmcblk0p5",
    "miner_tmp_persistent": "/dev/mmcblk0p6",
    "nvdata_persistent": "/dev/mmcblk0p7",
}

# Any hit rejects the payload: held third-party corpora are analysis-only
# and must never ride inside a shipping package (Unlocker2 precedent).
# Extended 2026-11-07 per CVITEK-DONOR-RE wave-2 / risk R9: the Braiins
# helper names and the VNish vendor backdoor-key user must never ride either.
FOREIGN_PAYLOAD_MARKERS: tuple[bytes, ...] = (
    b"anthillos",
    b"anthill",
    b"vnish",
    b"boser",
    b"braiins",
    b"atlas@anthill",
)

_NOT_AUTHORIZED_HEADER = """\
# DCENT OS CV runtime overlay applier - CONTRACT ARTIFACT.
# Generated by dcent_toolbox.core.cv_overlay_package. NOT AUTHORIZED FOR
# EXECUTION ON ANY MINER: the DCENT_OS cv1835 payload gate (evidence-only,
# fail-closed board) must clear first, and entry requires explicit root
# authorization. Decode reference: sessions 2026-08-14/15 (held assets).
"""

_BOOT_SCRIPT_TEMPLATE = f"""\
{_NOT_AUTHORIZED_HEADER}\
#
# Mechanism (desk-proven): stock / is a VOLATILE RAM rootfs (p3 carries
# minerfs.gz). This runtime-only package leaves that ramdisk unchanged and
# installs no persistent boot hook. Stage this script + payload on /nvdata
# and re-apply after every power cycle.

DCENT_ROOT={STAGE_ROOT}

echo "dcent-cv-overlay: stopping stock web + update rail (runtime-only)"
killall -9 lighttpd 2>/dev/null || true
killall -9 daemons 2>/dev/null || true
killall -9 cgminer 2>/dev/null || true
killall -9 S52miner_act 2>/dev/null || true
killall -9 monitorcg 2>/dev/null || true

echo "dcent-cv-overlay: redirecting /config (stock kept at /config-stock)"
if [ ! -d /config-stock ]; then
    umount /config 2>/dev/null || true
    mkdir -p /config-stock
    mount -t ext4 -o sync /dev/mmcblk0p5 /config-stock 2>/dev/null || true
fi
mkdir -p "$DCENT_ROOT/config"
mount --bind "$DCENT_ROOT/config" /config 2>/dev/null || true

echo "dcent-cv-overlay: applying userspace overlay (volatile /)"
if ! tar -xzf "$DCENT_ROOT/{OVERLAY_PAYLOAD_NAME}" -C /; then
    echo "dcent-cv-overlay: overlay extraction failed" >&2
    exit 1
fi

echo "dcent-cv-overlay: passing stock identity through the config redirect"
[ -e /config-stock/mac ] && ln -sf /config-stock/mac /config/mac
[ -e /config-stock/network.conf ] \\
    && ln -sf /config-stock/network.conf /config/network.conf
[ -e /config-stock/sn ] && ln -sf /config-stock/sn /config/serial

# Success reports applied bytes and attempted init exit statuses only.
# Mining readiness still requires independent runtime observations.
echo "dcent-cv-overlay: starting DCENT services"
for svc in /etc/init.d/S37* /etc/init.d/S46* /etc/init.d/S82*; do
    if [ -x "$svc" ]; then
        if ! "$svc" start; then
            echo "dcent-cv-overlay: service start failed: $svc" >&2
            exit 1
        fi
    fi
done
echo "dcent-cv-overlay: applied (volatile; re-apply after next power cycle)"
"""

_UNINSTALL_SCRIPT_TEMPLATE = f"""\
{_NOT_AUTHORIZED_HEADER}\
#
# Uninstall scope: runtime / is volatile RAM. Remove this staged payload
# and reboot into the existing backing ramdisk. This script does not
# restore any separate ramdisk-partition modification.

echo "dcent-cv-overlay: removing staged payload"
[ -d {STAGE_ROOT} ] && rm -rf {STAGE_ROOT}
sync
echo "dcent-cv-overlay: removed; rebooting"
reboot
"""


class CvOverlayPackageError(Exception):
    """Base error for CV overlay package construction."""


class PayloadContractError(CvOverlayPackageError):
    """The supplied payload dir violates the CV overlay contract."""


class ForeignPayloadError(PayloadContractError):
    """The payload contains third-party (held-corpus) content."""


@dataclass(frozen=True)
class CvOverlayPackage:
    """A built CV overlay package plus its decoded-contract manifest."""

    path: Path
    manifest: Mapping[str, Any]
    payload_sha256: str


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _stream_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_payload_contract(
    payload_dir: Path, board_target: str
) -> None:
    identity = payload_dir / "etc" / "dcentos" / "board_target"
    if not identity.is_file():
        raise PayloadContractError(
            "payload is missing etc/dcentos/board_target (the DCENT_OS "
            "board identity file); a CV overlay payload must be a "
            "DCENT_OS cvitek rootfs-overlay export"
        )
    actual = identity.read_text(encoding="utf-8").strip()
    if actual != board_target:
        raise PayloadContractError(
            f"payload board_target {actual!r} != expected {board_target!r}"
        )
    for path in sorted(payload_dir.rglob("*")):
        if not path.is_file():
            continue
        data = path.read_bytes()
        lowered = data.lower()
        for marker in FOREIGN_PAYLOAD_MARKERS:
            if marker in lowered:
                raise ForeignPayloadError(
                    f"payload file {path.name} contains foreign marker "
                    f"{marker.decode()!r} — held third-party corpora are "
                    "analysis-only and may never enter a shipping "
                    "package (Unlocker2 precedent)"
                )


def _add_bytes(
    tar: tarfile.TarFile, arcname: str, data: bytes, mode: int
) -> None:
    info = tarfile.TarInfo(arcname)
    info.size = len(data)
    info.mode = mode
    info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def build_cv_overlay_package(
    payload_dir: Path | str,
    out_path: Path | str,
    *,
    version: str,
    board_target: str = BOARD_TARGET_CV,
) -> CvOverlayPackage:
    """Build a CV stock userspace-overlay package (desk artifact only).

    ``payload_dir`` is a DCENT_OS cvitek rootfs-overlay export (its
    ``etc/dcentos/board_target`` must equal ``board_target``). The output
    is a single ``.tar.gz`` staging ``{OVERLAY_PAYLOAD_NAME}``, the
    generated runtime applier, the uninstall script, and a manifest that
    stamps ``authorizes_execution: false`` until the dcentos cv1835
    promotion gate clears.
    """
    payload = Path(payload_dir)
    out = Path(out_path)
    if not payload.is_dir():
        raise PayloadContractError(f"payload dir {payload} does not exist")
    _validate_payload_contract(payload, board_target)

    out.parent.mkdir(parents=True, exist_ok=True)
    overlay_blob_path = out.parent / OVERLAY_PAYLOAD_NAME
    with tarfile.open(overlay_blob_path, "w:gz") as tar:
        for path in sorted(payload.rglob("*")):
            tar.add(
                path, arcname=path.relative_to(payload).as_posix(),
                recursive=False,
            )
    try:
        payload_sha = _stream_sha256(overlay_blob_path)
        boot_script = _BOOT_SCRIPT_TEMPLATE.encode("utf-8")
        uninstall_script = _UNINSTALL_SCRIPT_TEMPLATE.encode("utf-8")
        manifest: dict[str, Any] = {
            "name": "dcent-cv-overlay",
            "version": version,
            "platform": "cv",
            "board_target": board_target,
            "package_kind": "cv-stock-userspace-overlay",
            "persistence_model": PERSISTENCE_MODEL,
            "persistent_route": PERSISTENT_ROUTE,
            "incumbent_scan_policy": INCUMBENT_SCAN_POLICY,
            "stock_partitions": dict(STOCK_PARTITIONS),
            "stage_root": STAGE_ROOT,
            "entry_script": ENTRY_SCRIPT,
            "uninstall_script": UNINSTALL_SCRIPT,
            "rebootstrap": (
                "required after every power cycle for this runtime overlay: "
                "p3 = minerfs.gz supplies the volatile RAM rootfs; this "
                "package installs no persistent boot hook and leaves p3 "
                "unchanged. Re-apply via SSH or a fleet janitor service"
            ),
            "entry_requirement": (
                "root on the box (local foothold second stage; the "
                "remote lane is ecosystem-signed-BMU-only)"
            ),
            "payload_sha256": payload_sha,
            "boot_script_sha256": _sha256_bytes(boot_script),
            "uninstall_script_sha256": _sha256_bytes(uninstall_script),
            "authorizes_execution": False,
            "dcentos_payload_gate": (
                "DCENT_OS cv1835 board is evidence-only/fail-closed "
                "(no defconfig, refusal hooks); producing a real payload "
                "requires its promotion gate — this package carries "
                "contract tooling only"
            ),
            "decode_sources": (
                "held VNish 1.2.7 s19kpro-cv installer (bootos.sh, "
                "boot ELF wrapper, remove_firmware, Phoenix janitor "
                "model); held bitmain-stock-s19jpro-20221226 CV rootfs "
                "(updateporc.sh dd map p1/p3/p4, S00partition p5/p6/p7, "
                "inittab/rcS full sweep)"
            ),
        }
        manifest_blob = json.dumps(
            manifest, indent=2, sort_keys=True
        ).encode("utf-8")
        with tarfile.open(out, "w:gz") as tar:
            _add_bytes(tar, OVERLAY_PAYLOAD_NAME, overlay_blob_path.read_bytes(), 0o644)
            _add_bytes(tar, ENTRY_SCRIPT, boot_script, 0o755)
            _add_bytes(tar, UNINSTALL_SCRIPT, uninstall_script, 0o755)
            _add_bytes(tar, MANIFEST_NAME, manifest_blob, 0o644)
    finally:
        overlay_blob_path.unlink(missing_ok=True)
    return CvOverlayPackage(
        path=out, manifest=manifest, payload_sha256=payload_sha
    )


# This additive API creates bytes only. The runtime-overlay package above
# continues to install no persistent hook and grants no device-write authority.
MINERFS_STARTUP_ENTRY = "etc/init.d/S78dcentos"
_MAX_MINERFS_BYTES = 512 * 1024 * 1024
_MAX_NEWC_ENTRIES = 100000
_MAX_NEWC_NAME = 4096
_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")

_STARTUP_SCRIPT = f"""#!/bin/sh
# Original DCENT_OS startup handoff; staged runtime package required.
case "${{1:-start}}" in
    start)
        DCENT_BOOT={STAGE_ROOT}/{ENTRY_SCRIPT}
        [ -f "$DCENT_BOOT" ] && [ -x "$DCENT_BOOT" ] || exit 0
        exec /bin/sh "$DCENT_BOOT"
        ;;
    *) exit 0 ;;
esac
""".encode("utf-8")


@dataclass(frozen=True)
class CvMinerfsStartupPayload:
    """An offline compact minerfs candidate, never an installed-device receipt."""

    image: bytes
    manifest: Mapping[str, Any]


def _inspect_newc_stream(data: bytes) -> dict[str, Any]:
    """Check wire bounds/CRC without extracting or interpreting stock scripts.

    Linux permits zero padding, concatenated archives, optional trailers and
    extra filename NUL padding. A trailerless valid final file is accepted.
    """
    position = 0
    entries = trailers = headers = 0
    magics: set[str] = set()
    view = memoryview(data)
    while position < len(data):
        while position < len(data) and data[position] == 0:
            position += 1
        if position == len(data):
            break
        if position % 4 or position + 110 > len(data):
            raise PayloadContractError("first minerfs newc header is misaligned or truncated")
        magic = data[position:position + 6]
        if magic not in (b"070701", b"070702"):
            raise PayloadContractError("first minerfs stream is not newc070701/070702")
        raw_fields = data[position + 6:position + 110]
        if any(byte not in _HEX_BYTES for byte in raw_fields):
            raise PayloadContractError("invalid newc hexadecimal header field")
        fields = [int(raw_fields[index:index + 8], 16) for index in range(0, 104, 8)]
        size, name_size, checksum = fields[6], fields[11], fields[12]
        if not 1 < name_size <= _MAX_NEWC_NAME:
            raise PayloadContractError("newc filename exceeds its bounded wire contract")
        name_start = position + 110
        name_end = name_start + name_size
        if name_end > len(data) or data[name_end - 1] != 0:
            raise PayloadContractError("newc filename is truncated or lacks its NUL")
        name = data[name_start:name_end].rstrip(b"\0")
        if not name or b"\0" in name:
            raise PayloadContractError("invalid newc filename encoding")
        body_start = (name_end + 3) & ~3
        body_end = body_start + size
        if body_end > len(data):
            raise PayloadContractError("newc file data extends beyond the first stream")
        if magic == b"070702" and sum(view[body_start:body_end]) & 0xffffffff != checksum:
            raise PayloadContractError("newc070702 data checksum mismatch")
        headers += 1
        if headers > _MAX_NEWC_ENTRIES:
            raise PayloadContractError("first minerfs stream has too many newc entries")
        if name == b"TRAILER!!!":
            if size:
                raise PayloadContractError("newc trailer unexpectedly contains file data")
            trailers += 1
        else:
            entries += 1
        magics.add(magic.decode("ascii"))
        position = body_end
    if not headers:
        raise PayloadContractError("first minerfs stream contains no newc archive")
    return {"entries": entries, "trailers": trailers, "formats": sorted(magics)}


def _first_minerfs_member(data: bytes, max_unpacked_bytes: int) -> tuple[int, bytes]:
    decoder = zlib.decompressobj(31)
    decoded = bytearray()
    position = 0
    try:
        while position < len(data):
            block = data[position:position + 65536]
            decoded.extend(decoder.decompress(block, max_unpacked_bytes - len(decoded) + 1))
            position += len(block)
            if len(decoded) > max_unpacked_bytes:
                raise PayloadContractError("first minerfs gzip exceeds its decoded-size bound")
            if decoder.eof:
                return position - len(decoder.unused_data), bytes(decoded)
            if decoder.unconsumed_tail:
                raise PayloadContractError("first minerfs gzip exceeded its decoder bound")
    except zlib.error as error:
        raise PayloadContractError("invalid first minerfs gzip header, CRC or trailer") from error
    raise PayloadContractError("truncated first minerfs gzip member")


def _startup_newc() -> bytes:
    archive = bytearray()
    items = (
        (b"etc", 0o040755, b"", 2),
        (b"etc/init.d", 0o040755, b"", 2),
        (MINERFS_STARTUP_ENTRY.encode("ascii"), 0o100755, _STARTUP_SCRIPT, 1),
        (b"TRAILER!!!", 0, b"", 1),
    )
    for inode, (name, mode, body, links) in enumerate(items, 1):
        fields = (inode, mode, 0, 0, links, 0, len(body), 0, 0, 0, 0, len(name) + 1, 0)
        archive.extend(b"070701" + b"".join(f"{value:08x}".encode("ascii") for value in fields))
        archive.extend(name + b"\0")
        archive.extend(b"\0" * (-len(archive) % 4))
        archive.extend(body)
        archive.extend(b"\0" * (-len(archive) % 4))
    archive.extend(b"\0" * (-len(archive) % 512))
    return bytes(archive)


def build_cv_minerfs_startup_payload(
    minerfs: bytes,
    *,
    capacity_bytes: int,
    board_target: str = BOARD_TARGET_CV,
    replace_existing_tail: bool = False,
    max_unpacked_bytes: int = _MAX_MINERFS_BYTES,
    expected_staged_entry_sha256: str | None = None,
) -> CvMinerfsStartupPayload:
    """Build an original startup extension around an exact preserved gzip member.

    ``capacity_bytes`` is supplied by an independently admitted target layout,
    not inferred from a model label. Unknown suffix content is replaced only
    with explicit ``replace_existing_tail=True``. The returned image is compact,
    ends in one0xff byte and does not claim to erase old on-device suffix bytes.
    Stage the existing runtime package separately at its shared STAGE_ROOT;
    this function neither reads/writes a device nor installs or executes it.
    """
    if type(minerfs) is not bytes or not 0 < len(minerfs) <= _MAX_MINERFS_BYTES:
        raise PayloadContractError("bounded minerfs bytes are required")
    if type(capacity_bytes) is not int or capacity_bytes <= 0 or len(minerfs) > capacity_bytes:
        raise PayloadContractError("minerfs input exceeds the explicit target capacity")
    if type(max_unpacked_bytes) is not int or not 0 < max_unpacked_bytes <= _MAX_MINERFS_BYTES:
        raise PayloadContractError("invalid first-stream decoded-size bound")
    if type(replace_existing_tail) is not bool or not isinstance(board_target, str) or not board_target.strip():
        raise PayloadContractError("explicit tail intent and board identity are required")
    if expected_staged_entry_sha256 is not None and (
            type(expected_staged_entry_sha256) is not str or len(expected_staged_entry_sha256) != 64
            or any(c not in "0123456789abcdef" for c in expected_staged_entry_sha256)):
        raise PayloadContractError("explicit staged entry SHA-256 must be lowercase hex")
    first_end, decoded = _first_minerfs_member(minerfs, max_unpacked_bytes)
    structure = _inspect_newc_stream(decoded)
    tail = minerfs[first_end:]
    nonpadding_tail = any(byte not in (0, 255) for byte in tail)
    if nonpadding_tail and not replace_existing_tail:
        raise PayloadContractError("existing nonpadding minerfs suffix requires explicit replace_existing_tail intent")
    newc = _startup_newc()
    member = gzip.compress(newc, compresslevel=9, mtime=0)
    # Normalize gzip's informational OS byte across supported Python hosts.
    member = member[:9] + b"\xff" + member[10:]
    append_offset = (first_end + 3) & ~3
    image = minerfs[:first_end] + b"\0" * (append_offset - first_end) + member + b"\xff"
    if len(image) > capacity_bytes:
        raise PayloadContractError("preserved first member plus startup extension exceeds target capacity")
    manifest: dict[str, Any] = {
        "schema": "dcentos.cv-minerfs-startup-payload.v1",
        "board_target": board_target,
        "artifact_kind": "offline-minerfs-startup-candidate",
        "persistent_route": PERSISTENT_ROUTE,
        "admission_reference_law": (
            "the cv1835 admission gate pins sha256 over the FIRST "
            "first_member_bytes of p3; this artifact's first_member_sha256 "
            "must equal the reference registered for board_target "
            "(dcent_toolbox.core.cv1835_overlay_admission) before any "
            "device use — an unattributable p3 is not writable"
        ),
        "input_sha256": _sha256_bytes(minerfs),
        "first_member_sha256": _sha256_bytes(minerfs[:first_end]),
        "first_member_bytes": first_end,
        "first_member_preserved_exactly": True,
        "first_decoded_bytes": len(decoded),
        "first_newc_structure": structure,
        "discarded_input_suffix_bytes": len(tail),
        "discarded_input_suffix_sha256": _sha256_bytes(tail),
        "nonpadding_suffix_replaced_explicitly": nonpadding_tail and replace_existing_tail,
        "append_offset": append_offset,
        "alignment_padding_bytes": append_offset - first_end,
        "startup_archive_format": "070701",
        "startup_archive_bytes": len(newc),
        "startup_archive_sha256": _sha256_bytes(newc),
        "startup_member_sha256": _sha256_bytes(member),
        "startup_entry": MINERFS_STARTUP_ENTRY,
        "startup_entry_mode": 0o755,
        "startup_script_sha256": _sha256_bytes(_STARTUP_SCRIPT),
        "required_stage_root": STAGE_ROOT,
        "required_staged_entry": ENTRY_SCRIPT,
        "required_staged_entry_sha256": (expected_staged_entry_sha256 if expected_staged_entry_sha256 is not None
                                            else _sha256_bytes(_BOOT_SCRIPT_TEMPLATE.encode("utf-8"))),
        "runtime_package_persistence_model": PERSISTENCE_MODEL,
        "capacity_bytes": capacity_bytes,
        "output_bytes": len(image),
        "output_sha256": _sha256_bytes(image),
        "output_padded_to_capacity": False,
        "terminator_hex": "ff",
        "authorizes_execution": False,
        "authorizes_native_installation": False,
        "device_write_performed": False,
        "persistent_hook_installed_on_device": False,
        "stock_startup_unpacking_qualified": False,
        "hardware_boot_or_mining_qualified": False,
        "remaining_admission": "exact partition capacity, stock unpacking/init path, staged package and device write/recovery protocol",
    }
    return CvMinerfsStartupPayload(image=image, manifest=manifest)


def build_cv_minerfs_startup_payload_from_cimg(
    stock_cimg: bytes,
    *,
    capacity_bytes: int,
    board_target: str = BOARD_TARGET_CV,
    replace_existing_tail: bool = False,
    max_unpacked_bytes: int = _MAX_MINERFS_BYTES,
    expected_staged_entry_sha256: str | None = None,
) -> CvMinerfsStartupPayload:
    """Validate a stock CIMG minerfs component and build raw payload bytes.

    The existing recovery-component parser verifies the exact 128-byte CIMG
    v1 wrapper, declared lengths, minerfs role/LBA, reserved entry bytes and
    payload CRC32. Its CRC is corruption detection, not authentication.
    ``capacity_bytes`` bounds the raw partition payload and excludes the
    wrapper. The output starts with the preserved raw gzip member; it is not
    a rewritten CIMG/OTA package. No device path is opened or written.
    """
    if type(stock_cimg) is not bytes or not 128 < len(stock_cimg) <= _MAX_MINERFS_BYTES + 128:
        raise PayloadContractError("bounded CIMG minerfs component bytes are required")
    # Reuse the complete existing format contract; do not scan for gzip magic
    # or infer a header skip from the file name. This module import reads no
    # held artifacts; the called parser operates only on these supplied bytes.
    from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
        Cv1835VariantEvidenceError,
        _parse_cimg,
    )

    source_sha256 = _sha256_bytes(stock_cimg)
    try:
        source = _parse_cimg("minerfs.gz", stock_cimg, source_sha256)
    except Cv1835VariantEvidenceError as error:
        raise PayloadContractError("invalid CIMG minerfs component: " + str(error)) from error
    raw = stock_cimg[128:]
    candidate = build_cv_minerfs_startup_payload(
        raw,
        capacity_bytes=capacity_bytes,
        board_target=board_target,
        replace_existing_tail=replace_existing_tail,
        max_unpacked_bytes=max_unpacked_bytes,
        expected_staged_entry_sha256=expected_staged_entry_sha256,
    )
    manifest = dict(candidate.manifest)
    manifest.update({
        "schema": "dcentos.cv-minerfs-cimg-startup-payload.v1",
        "artifact_kind": "offline-raw-minerfs-startup-candidate-from-cimg",
        "output_format": "raw-gzip-members-not-cimg",
        "capacity_scope": "raw-minerfs-partition-payload-bytes",
        "source_container": {
            "format": "CIMG-v1",
            "bytes": len(stock_cimg),
            "sha256": source.sha256,
            "header_bytes": 128,
            "header_sha256": _sha256_bytes(stock_cimg[:128]),
            "image_name": source.image_name,
            "container_payload_bytes": source.container_payload_size,
            "raw_payload_bytes": source.payload_size,
            "raw_payload_sha256": source.inner_sha256,
            "raw_payload_format": source.inner_format,
            "payload_crc32": source.crc32,
            "crc32_verified": source.crc32_verified,
            "declared_destination_lba": source.destination_lba,
            "authenticated": False,
            "rebuilt": False,
        },
    })
    return CvMinerfsStartupPayload(image=candidate.image, manifest=manifest)
