# SPDX-License-Identifier: GPL-3.0-only
"""Compose or authenticate exact S19j-series BBCtrl volatile model cards."""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import stat
import struct
import subprocess
import tempfile
import zlib
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from dcent_toolbox.core.am3_bb_stock_recovery_auth import (
    FAT_BYTES,
    IMAGE_BYTES,
    SECTOR_BYTES,
    held_stock_inputs,
    image_mbr,
    verify_stock_signatures,
)
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from dcent_toolbox.bmu import parse_single_bmu
from dcent_toolbox.core import am3_bb_merged_stock_boot_inputs as merged_stock
from dcent_toolbox.core import am3_bb_modern_boot as modern
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.am3_bb_execution_media import read_exact_fat16_files
from dcent_toolbox.core.am3_bb_recovery_bundle import static_arm_helper
from dcent_toolbox.core.am3_bb_sd_authoring import MIB, P1_START, copy_sparse, run, uenv
from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip
from dcent_toolbox.core.native_sd_image import _open_regular, direct_path, direct_path_stat, read_direct_snapshot
from dcent_toolbox.core.uboot_legacy_image import parse_uboot_legacy_image

PREFIX = "dcent-recovery/"
KERNEL = PREFIX + "uImage"
DTB = PREFIX + "devicetree.dtb"
RAMDISK = PREFIX + "uramdisk.image.gz"
MANIFEST = PREFIX + "manifest.json"
SIGNATURE = PREFIX + "manifest.sig"
LIMITS = {"uEnv.txt": 512, KERNEL: 8 * MIB, DTB: MIB, RAMDISK: MIB,
          MANIFEST: 8192, SIGNATURE: 64}


@dataclass(frozen=True)
class ModelProfile:
    target: str
    schema: str
    label: bytes
    ramdisk_name: bytes
    init_sha256: str
    stock_loader_sha256: str
    stock_hardware_variant: str | None = None
    hashboard: str | None = None

    def marker(self) -> bytes:
        lines = [self.target]
        if self.stock_hardware_variant is not None:
            lines.append(self.stock_hardware_variant)
        if self.hashboard is not None:
            lines.append(self.hashboard)
        return ("\n".join(lines) + "\n").encode("ascii")


S19J = ModelProfile(
    target="am3-bb-s19j",
    schema="dcentos.bbctrl-s19j-volatile-model-card/v1",
    label=b"BBCS19J    ",
    ramdisk_name=b"DCENT S19j volatile model",
    init_sha256="b4772b6d8c348bf44a89e0b659d911e1f0618b203c518fe119a36cd5b6fbe6d5",
    stock_loader_sha256="541437c053007c401cba41ff185d97559789871020b9daa62968df3ca993bfa3",
)
S19J_PLUS = ModelProfile(
    target="am3-bb-s19j-plus",
    schema="dcentos.bbctrl-s19j-plus-bhb42701-volatile-model-card/v1",
    label=b"BBCS19JPLUS",
    ramdisk_name=b"DCENT S19j+ BHB42701 model",
    init_sha256="c97e0f22df5564c0986859dbbd15b69165e41c7e5a66831f1a2af2ff2b3ce594",
    stock_loader_sha256="8c6f796b2df4760dd520d1b9b49920ef43ce7fbf21ba5d19e96df1c6cc63978e",
    stock_hardware_variant="BBCtrl_BHB42701",
)
S19J_PRO_A = ModelProfile(
    target=merged_stock.S19J_PRO_A.target,
    schema="dcentos.bbctrl-s19j-pro-a-bhb42601-volatile-model-card/v1",
    label=b"BBCS19JPROA",
    ramdisk_name=b"DCENT S19j Pro-A BBCtrl model",
    init_sha256="c4a715df474040f69dc51b301142db479edf792e99e5e5cb86e9515d2b87a6da",
    stock_loader_sha256="131e02d8803c127f92e628b737e5c0dd117f8627028669c242686d031a3874e8",
    stock_hardware_variant=merged_stock.S19J_PRO_A.subtype,
)
S19J_PRO_PIC = ModelProfile(
    target=merged_stock.S19J_PRO_PIC.target,
    schema="dcentos.bbctrl-s19j-pro-pic-bhb42621-volatile-model-card/v1",
    label=b"BBCPIC42621",
    ramdisk_name=b"DCENT BHB42621 BBCtrl PIC model",
    init_sha256="84d717483d409dd2568979c4d9c6cef966ed3ec4dad64f17b50c9e8755b1bb97",
    stock_loader_sha256="f74c661430807fb7b25307518721fae4ccda76b7c442cf4db212f8aaf5e7830d",
    stock_hardware_variant=merged_stock.S19J_PRO_PIC.subtype,
    hashboard="BHB42621",
)
PROFILES = {profile.target: profile for profile in (S19J, S19J_PLUS, S19J_PRO_A, S19J_PRO_PIC)}


def model_environment(profile: ModelProfile) -> bytes:
    if profile.hashboard is not None:
        return b"uenvcmd=echo DCENT signed C78 PIC CPU model. Automatic boot disabled.\n"
    return uenv("ttyS0")


def pin(body: bytes) -> dict:
    return {"bytes": len(body), "sha256": sha256(body).hexdigest()}


def manifest_bytes(document: dict) -> bytes:
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def cpio(entries: dict[str, tuple[int, bytes, int, int]]) -> bytes:
    """Deterministic newc archive, root-owned, without external cpio execution."""
    result = bytearray()
    for inode, (name, (mode, body, major, minor)) in enumerate(
            [*sorted(entries.items()), ("TRAILER!!!", (0, b"", 0, 0))], start=1):
        fields = (inode, mode, 0, 0, 1, 0, len(body), 0, 0, major, minor, len(name.encode()) + 1, 0)
        result.extend(b"070701" + b"".join(f"{value:08x}".encode() for value in fields))
        result.extend(name.encode() + b"\0")
        result.extend(bytes((-len(result)) % 4))
        result.extend(body)
        result.extend(bytes((-len(result)) % 4))
    result.extend(bytes((-len(result)) % 512))
    return bytes(result)


def init_archive(init: bytes, profile: ModelProfile) -> bytes:
    if sha256(init).hexdigest() != profile.init_sha256:
        raise ValueError("reviewed S19j volatile model init digest required")
    static_arm_helper(init)
    entries = {name: (stat.S_IFDIR | 0o755, b"", 0, 0)
               for name in ("dev", "etc", "etc/dcentos")}
    entries["dev/console"] = (stat.S_IFCHR | 0o600, b"", 5, 1)
    entries["etc/dcentos/board_target"] = (stat.S_IFREG | 0o444, profile.marker(), 0, 0)
    entries["init"] = (stat.S_IFREG | 0o755, init, 0, 0)
    return cpio(entries)


def pack_ramdisk(init: bytes, profile: ModelProfile) -> bytes:
    payload = gzip.compress(init_archive(init, profile), mtime=0)
    header = struct.pack(">7I4B32s", 0x27051956, 0, 0, len(payload), 0, 0,
                         zlib.crc32(payload), 5, 2, 3, 0, profile.ramdisk_name)
    return header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + payload


def verify_payloads(files: dict[str, bytes], profile: ModelProfile) -> dict:
    if (sha256(files[KERNEL]).hexdigest() != modern.RECOVERY_KERNEL_SHA256 or
            sha256(files[DTB]).hexdigest() != modern.RECOVERY_DTB_SHA256 or
            files["uEnv.txt"] != model_environment(profile)):
        raise ValueError("exact S19j model kernel, DTB and boot profile required")
    ramdisk = parse_uboot_legacy_image(files[RAMDISK])
    if (ramdisk.os_id, ramdisk.architecture_id, ramdisk.image_type_id, ramdisk.compression_id,
            ramdisk.load_address, ramdisk.entry_address, ramdisk.timestamp) != (5, 2, 3, 0, 0, 0, 0):
        raise ValueError("unexpected S19j model ramdisk wrapper")
    raw = gunzip(ramdisk.payload, MIB)
    _, init = cpio_entries(raw).get("init", (None, b""))
    if raw != init_archive(init, profile):
        raise ValueError("S19j model ramdisk file inventory, ownership or identity differs")
    return modern.kernel_envelope(files[KERNEL])


def _merged_model_stock_evidence(source: dict, profile: ModelProfile) -> dict:
    expected = merged_stock.PROFILES[profile.target]
    roles = source.get("files", {})
    if (source.get("board_target") != profile.target or source.get("source_bmu") != expected.source_pin
            or source.get("stock_subtype") != profile.stock_hardware_variant
            or source.get("selected_inner_bmu_and_component_signatures_verified") is not True
            or source.get("selected_inner_bmu", {}).get("sha256") != expected.merge.sha256
            or roles.get("BOOT.bin", {}).get("sha256") != profile.stock_loader_sha256):
        raise ValueError("exact BBCtrl stock variant and bootloader required")
    evidence = {
        "stock_release": source["stock_release"], "stock_archive": source["source_bmu"],
        "stock_hardware_variant": source["stock_subtype"], "selected_inner_bmu": source["selected_inner_bmu"],
        "selected_inner_bmu_and_component_signatures_verified": True,
        "oem_public_key_sha256": source["public_key_sha256"], "stock_boot_roles": roles,
    }
    if profile.hashboard is not None:
        topology = source.get("stock_hashboard_topology", {})
        row = topology.get("stock_geometry", {}).get(profile.hashboard, {})
        if (profile.hashboard not in topology.get("stock_hashboard_selectors", ())
                or (row.get("asic"), row.get("chips_per_chain"), row.get("address_interval"), row.get("pic_type"))
                != ("BM1362", 126, 2, "PIC1704")):
            raise ValueError("exact signed BHB42621 stock topology required")
        evidence.update(hashboard=profile.hashboard, stock_topology_sha256=topology["topology_sha256"],
                        stock_hashboard_geometry=row)
    return evidence


def stock_evidence(archive: Path, exported: Path | None, scratch: Path, profile: ModelProfile) -> dict:
    if profile.target in merged_stock.PROFILES:
        action = "verify" if exported is not None else "inspect"
        result = merged_stock.process_stock_boot_inputs(profile.target, archive, action, exported)
        return _merged_model_stock_evidence(result["receipt"], profile)
    with held_stock_inputs(profile.target, archive, exported) as (source, roles, _check):
        if source.get("stock_hardware_variant") != profile.stock_hardware_variant:
            raise ValueError("exact S19j stock hardware variant required")
        report = verify_stock_signatures(profile.target, roles, scratch)
        bmu = roles["bin/update.bmu"]
        boot = parse_single_bmu(scratch / "stock-update.bmu").header.files[0]
        loader = bmu[boot.data_offset:boot.data_offset + boot.size]
        if sha256(loader).hexdigest() != profile.stock_loader_sha256:
            raise ValueError("exact S19j resident loader evidence differs")
        evidence = {"stock_release": source["stock_release"], "stock_archive": source["source_archive"],
                    "stock_bmu": pin(bmu), "resident_loader": pin(loader),
                    "stock_dtb": pin(roles["devicetree.dtb"]), **report}
        if profile.stock_hardware_variant is not None:
            evidence["stock_hardware_variant"] = profile.stock_hardware_variant
        return evidence


def payload_manifest(files: dict, stock: dict, profile: ModelProfile) -> dict:
    return {"schema": profile.schema, "board_target": profile.target, "model_only": True,
            "physical_boot_verified": False, "boot_or_install_authority": False,
            "load_profile": modern.LOAD_PROFILE, "stock_evidence": stock,
            **({"hashboard": profile.hashboard, "automatic_boot": False} if profile.hashboard is not None else {}),
            "files": {name: pin(body) for name, body in files.items() if name not in (MANIFEST, SIGNATURE)}}


def read_file(path: Path, limit: int, resources: list) -> bytes:
    path = ordinary._canonical(path)
    parent = ordinary._Directory(path.parent)
    resources.append(parent)
    file = ordinary._File(parent, path.name, limit)
    resources.append(file)
    body = b"".join(file.chunks())
    if sha256(body).hexdigest() != file.sha:
        raise ValueError("ordinary input changed during read")
    return body


def compose_image(files: dict[str, bytes], scratch: Path, profile: ModelProfile) -> Path:
    fat = scratch / "stage.fat"
    with fat.open("xb") as volume:
        volume.truncate(FAT_BYTES)
    run(["mkfs.fat", "--invariant", "-a", "-F", "16", "-h", str(P1_START),
         "-n", profile.label.decode().strip(), str(fat)], cwd=scratch)
    run(["mmd", "-i", str(fat), "::/" + PREFIX.rstrip("/")], cwd=scratch)
    for index, (name, body) in enumerate(files.items()):
        source = scratch / f"role-{index}"
        with source.open("xb") as staged:
            staged.write(body)
        run(["mcopy", "-i", str(fat), str(source), "::/" + name], cwd=scratch)
    image = scratch / "candidate.img"
    with image.open("xb") as output:
        output.write(image_mbr())
        copy_sparse(fat, output, SECTOR_BYTES)
        output.truncate(IMAGE_BYTES)
        output.flush()
        os.fchmod(output.fileno(), 0o600)
        os.fsync(output.fileno())
    return image


def extract_image(image: ordinary._File, scratch: Path, profile: ModelProfile, *, limits=LIMITS) -> dict[str, bytes]:
    if image.size != IMAGE_BYTES or os.pread(image.fd, SECTOR_BYTES, 0) != image_mbr():
        raise ValueError("BBCtrl model card partition table differs")
    fat = scratch / "readback.fat"
    with fat.open("xb") as volume:
        for chunk in image.chunks(SECTOR_BYTES):
            if chunk.strip(b"\0"):
                volume.write(chunk)
            else:
                volume.seek(len(chunk), os.SEEK_CUR)
        volume.truncate(FAT_BYTES)
    with fat.open("rb") as volume:
        header = volume.read(SECTOR_BYTES)
    if (header[510:] != b"\x55\xaa" or header[54:62] != b"FAT16   " or header[43:54] != profile.label or
            struct.unpack_from("<H", header, 11)[0] != SECTOR_BYTES or
            struct.unpack_from("<II", header, 28) != (P1_START, FAT_BYTES // SECTOR_BYTES)):
        raise ValueError("exact model FAT16 geometry required for the selected board target")
    run(["fsck.fat", "-n", str(fat)], cwd=scratch)
    names = run(["mdir", "-a", "-b", "-s", "-i", str(fat), "::"], cwd=scratch).splitlines()
    expected = {"::/" + PREFIX, *("::/" + name for name in limits)}
    if set(names) != expected or len(names) != len(expected):
        raise ValueError("model FAT16 file inventory differs")
    files = {}
    for name, limit in limits.items():
        # Bound extraction before loading bytes from untrusted FAT into Python.
        with subprocess.Popen(["mcopy", "-i", str(fat), "::/" + name, "-"],
                              cwd=scratch, stdout=subprocess.PIPE) as process:
            try:
                body = process.stdout.read(limit + 1)
                if len(body) > limit:
                    raise ValueError(f"model FAT16 member exceeds its bound: {name}")
                if process.wait() != 0:
                    raise ValueError(f"model FAT16 member extraction failed: {name}")
            finally:
                if process.poll() is None:
                    process.kill()
        files[name] = body
    image.check()
    return files


def read_portable_card(staged, profile):
    if staged.read(SECTOR_BYTES) != image_mbr():
        raise ValueError("BBCtrl model card partition table differs")
    if int.from_bytes(staged.read(SECTOR_BYTES)[28:32], "little") != P1_START:
        raise ValueError("BBCtrl model FAT partition offset differs")
    return read_exact_fat16_files(staged, offset=SECTOR_BYTES, size=FAT_BYTES, label=profile.label,
                                  directories={PREFIX.rstrip("/")}, file_limits=LIMITS)


def _verify_stock_model_files(files, trust, stock, profile):
    try:
        trust.verify(files[SIGNATURE], files[MANIFEST])
    except InvalidSignature as error:
        raise ValueError("S19j model signature rejected by the selected public key") from error
    manifest = payload_manifest(files, stock, profile)
    if files[MANIFEST] != manifest_bytes(manifest):
        raise ValueError("signed S19j model descriptor does not match the exact files and stock provenance")
    return manifest, verify_payloads(files, profile)


def verify_open_card(candidate, trust, stock, scratch, profile, expected_image_sha256):
    if expected_image_sha256 is not None and candidate.sha != expected_image_sha256:
        raise ValueError("complete S19j model image differs from its independent SHA-256 pin")
    return _verify_stock_model_files(extract_image(candidate, scratch, profile), trust, stock, profile)


def card_report(image_sha256, trust, manifest, envelope, image, action):
    if isinstance(trust, Ed25519PublicKey):
        key_bytes = trust.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    else:
        key_bytes = trust.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {**manifest, "action": action, "state": "verified", "image_path": str(image),
            "image_bytes": IMAGE_BYTES, "image_sha256": image_sha256, "filesystem": "FAT16",
            "kernel_envelope": envelope, "independent_public_key": action != "compose",
            "public_key_sha256": sha256(key_bytes).hexdigest(),
            "device_contact": "none"}


def publish_card(candidate, parent, output_name, resources):
    original = os.fstat(candidate.fd)
    candidate.check()
    parent.check()
    directory = candidate.directory
    os.link(candidate.name, output_name, src_dir_fd=directory.fd, dst_dir_fd=parent.fd, follow_symlinks=False)
    try:
        os.unlink(candidate.name, dir_fd=directory.fd)
        published = ordinary._File(parent, output_name, IMAGE_BYTES)
        resources.append(published)
        if not os.path.samestat(original, os.fstat(published.fd)) or published.sha != candidate.sha:
            raise ValueError("output differs from the verified model stage")
        os.fsync(parent.fd)
        published.check()
    except (OSError, ValueError) as error:
        raise ordinary.CopyError(f"Model output linked before final readback failed: {error}",
                                 {"output_created": True}) from error


def process_card(args: argparse.Namespace) -> dict:
    if not ordinary._backend_available():
        raise ValueError("S19j model card needs the Linux anchored-file backend")
    profile = PROFILES[args.board_target]
    compose = args.action == "compose"
    image = ordinary._canonical(args.image)
    if image.suffix != ".img" or (compose and image.exists()):
        raise ValueError("choose a direct ordinary .img path, with a new name when composing")
    expected_image_sha256 = None if compose else args.expected_image_sha256
    if expected_image_sha256 is not None and not re.fullmatch(r"[a-f0-9]{64}", expected_image_sha256):
        raise ValueError("image pin must be a lowercase SHA-256 digest")
    with ordinary._resources() as resources:
        parent = ordinary._Directory(image.parent)
        resources.append(parent)
        parent_info = os.fstat(parent.fd)
        if compose and (parent_info.st_uid != os.geteuid() or parent_info.st_mode & 0o022):
            raise ValueError("choose an owned output parent without group or world write permission")
        with tempfile.TemporaryDirectory(prefix=".dcent-bb-s19j-", dir=parent.path if compose else None) as folder:
            scratch = Path(folder)
            stock = stock_evidence(args.stock_archive, args.stock_inputs, scratch, profile)
            if compose:
                key = serialization.load_pem_private_key(read_file(args.signing_key, 4096, resources), password=None)
                if not isinstance(key, Ed25519PrivateKey):
                    raise ValueError("Ed25519 model signing key required")
                trust = key.public_key()
                files = {"uEnv.txt": model_environment(profile),
                         KERNEL: read_file(args.kernel, LIMITS[KERNEL], resources),
                         DTB: read_file(args.dtb, LIMITS[DTB], resources),
                         RAMDISK: pack_ramdisk(read_file(args.init, MIB, resources), profile)}
                verify_payloads(files, profile)
                files[MANIFEST] = manifest_bytes(payload_manifest(files, stock, profile))
                files[SIGNATURE] = key.sign(files[MANIFEST])
                staged = compose_image(files, scratch, profile)
                directory = ordinary._Directory(scratch, parent=parent)
                resources.append(directory)
                candidate = ordinary._File(directory, staged.name, IMAGE_BYTES)
            else:
                trust = serialization.load_pem_public_key(read_file(args.trusted_key, 4096, resources))
                if not isinstance(trust, Ed25519PublicKey):
                    raise ValueError("independent Ed25519 model public key required")
                candidate = ordinary._File(parent, image.name, IMAGE_BYTES)
            resources.append(candidate)
            manifest, envelope = verify_open_card(candidate, trust, stock, scratch, profile, expected_image_sha256)
            if compose:
                publish_card(candidate, parent, image.name, resources)
            return card_report(candidate.sha, trust, manifest, envelope, image, args.action)


def exact_gzip_chunks(chunks, expected_size):
    decoder = zlib.decompressobj(31)
    remaining = expected_size
    try:
        for chunk in chunks:
            while chunk:
                if decoder.eof:
                    raise ValueError("model image gzip has trailing bytes or another member")
                body = decoder.decompress(chunk, min(remaining + 1, MIB))
                remaining -= len(body)
                if remaining < 0:
                    raise ValueError("model image gzip exceeds the exact expanded size")
                if decoder.unused_data:
                    raise ValueError("model image gzip has trailing bytes or another member")
                if body:
                    yield body
                chunk = decoder.unconsumed_tail
    except zlib.error as error:
        raise ValueError("model image gzip is invalid") from error
    if not decoder.eof or remaining != 0:
        raise ValueError("model image gzip is truncated or has the wrong expanded size")


def _model_image_digest(stream, label):
    digest = sha256()
    stream.seek(0)
    remaining = IMAGE_BYTES
    while remaining:
        block = stream.read(min(remaining, MIB))
        if not block:
            raise ValueError(f"{label} is shorter than the expected image")
        digest.update(block)
        remaining -= len(block)
    if stream.read(1):
        raise ValueError(f"{label} exceeds the expected image size")
    return digest.hexdigest()


def _prepare_output_path(output, label):
    path, parents = direct_path(Path(output).expanduser(), label=f"{label} output")
    if path.suffix != ".img" or path.exists() or path.is_symlink():
        raise ValueError("choose a new direct ordinary .img output")
    parent = parents[path.parent]
    if os.name == "posix" and (parent.st_uid != os.geteuid() or parent.st_mode & 0o022):
        raise ValueError("choose an owned output parent without group or world write permission")
    return path, parents


def _publish_portable_card(stage, output, parents, verified, image_digest, outcome, label):
    def check_parents():
        if any(not os.path.samestat(prior, direct_path_stat(path, label=f"{label} output"))
               for path, prior in parents.items()):
            raise ValueError(f"{label} output parent changed during preparation")

    check_parents()
    ready = direct_path_stat(stage, label=f"{label} staging file")
    if (not stat.S_ISREG(ready.st_mode) or ready.st_nlink != 1 or ready.st_size != IMAGE_BYTES
            or ordinary._metadata(ready) != ordinary._metadata(verified)):
        raise ValueError(f"Verified {label} staging file changed before publication")
    # Windows refuses existing rename destinations. POSIX link is exclusive.
    if os.name == "nt":
        os.rename(stage, output)
    else:
        os.link(stage, output, follow_symlinks=False)
    outcome["output_created"] = True
    if os.name != "nt":
        stage.unlink()

    current = direct_path_stat(output, label=f"{label} output")
    if not os.path.samestat(current, verified) or current.st_nlink != 1 or current.st_size != IMAGE_BYTES:
        raise ValueError(f"Published {label} file identity differs")
    with _open_regular(output, current, label=f"{label} output") as readback:
        before = os.fstat(readback.fileno())
        digest = _model_image_digest(readback, label)
        after = os.fstat(readback.fileno())
        if digest != image_digest or ordinary._metadata(after) != ordinary._metadata(before):
            raise ValueError(f"Published {label} failed full readback")
    if ordinary._metadata(direct_path_stat(output, label=f"{label} output")) != ordinary._metadata(current):
        raise ValueError(f"Published {label} changed during readback")
    check_parents()
    outcome["full_output_readback"] = True


def verify_model_on_host(image, key, expected_image_sha256, verify, *, label, output=None, key_type=Ed25519PublicKey):
    """Authenticate a model and optionally publish a fresh readback-verified host file."""
    if not re.fullmatch(r"[a-f0-9]{64}", expected_image_sha256):
        raise ValueError("independently supplied lowercase image SHA-256 required")
    image = Path(image).expanduser().absolute()
    packed = image.name.endswith(".img.gz")
    if not packed and image.suffix != ".img":
        raise ValueError("choose a direct ordinary .img or .img.gz input")
    if output is not None:
        output, parents = _prepare_output_path(output, label)
    public_key = read_direct_snapshot(Path(key).expanduser(), 4096, label=f"{label} public key")
    trust = serialization.load_pem_public_key(public_key)
    if not isinstance(trust, key_type):
        raise ValueError(f"independent public key of the selected {label} type required")
    source = read_direct_snapshot(image, IMAGE_BYTES + MIB if packed else IMAGE_BYTES, label=label)
    input_digest = sha256(source).hexdigest()
    if not packed and len(source) != IMAGE_BYTES:
        raise ValueError(f"{label} size differs")

    outcome = {"output_created": False, "full_output_readback": False}
    try:
        with ExitStack() as stack:
            if output is not None:
                directory = stack.enter_context(tempfile.TemporaryDirectory(prefix=".dcent-model-", dir=output.parent))
                stage = Path(directory) / "model.img"
                staged = stack.enter_context(stage.open("x+b"))
                if hasattr(os, "fchmod"):
                    os.fchmod(staged.fileno(), 0o600)
            else:
                staged = stack.enter_context(tempfile.TemporaryFile(mode="w+b") if packed else io.BytesIO(source))
            if packed:
                for block in exact_gzip_chunks((source,), IMAGE_BYTES):
                    staged.write(block)
            elif output is not None:
                staged.write(source)
            if output is not None:
                staged.flush()
                os.fsync(staged.fileno())
                verified = os.fstat(staged.fileno())
            image_digest = _model_image_digest(staged, label) if packed or output is not None else input_digest
            if image_digest != expected_image_sha256:
                raise ValueError(f"{label} differs from its independent SHA-256 pin")
            staged.seek(0)
            manifest, envelope = verify(staged, trust)
            if output is not None:
                if ordinary._metadata(os.fstat(staged.fileno())) != ordinary._metadata(verified):
                    raise ValueError(f"Verified {label} staging file changed during review")
                staged.close()
                closed = direct_path_stat(stage, label=f"{label} staging file")
                if not os.path.samestat(closed, verified) or closed.st_nlink != 1:
                    raise ValueError(f"Verified {label} staging file identity changed on close")
                if ordinary._metadata(closed) != ordinary._metadata(verified):
                    # A host can finalize the write timestamp when the file closes.
                    with _open_regular(stage, closed, label=f"{label} staging file") as readback:
                        if (_model_image_digest(readback, label) != image_digest
                                or ordinary._metadata(os.fstat(readback.fileno())) != ordinary._metadata(closed)):
                            raise ValueError(f"Verified {label} staging file changed on close")
                _publish_portable_card(stage, output, parents, closed, image_digest, outcome, label)
    except (OSError, ValueError) as error:
        if outcome["output_created"]:
            raise ordinary.CopyError(str(error), outcome) from error
        raise
    receipt = card_report(image_digest, trust, manifest, envelope, output or image,
                          "prepare" if output is not None else "verify")
    return {**receipt, "proof_scope": "verified ordinary volatile model media", "input_path": str(image),
            "input_sha256": input_digest, "input_bytes": len(source), "input_format": "gzip" if packed else "raw",
            "output_created": outcome["output_created"], "device_write_performed": False, "network_contact": "none",
            **({"full_output_readback": outcome["full_output_readback"]} if output is not None else {})}


def verify_local_model(target: str, image: Path, stock_archive: Path, trusted_key: Path,
                       expected_image_sha256: str, *, output: Path | None = None,
                       stock_receipt: dict | None = None) -> dict:
    """Verify or prepare a fresh ordinary model image without installer authority."""
    profile = PROFILES.get(target)
    if profile is None:
        raise ValueError("exact BBCtrl stock-backed model target required")

    stock = None
    if target in merged_stock.PROFILES:
        if stock_receipt is None:
            stock_receipt = merged_stock.process_stock_boot_inputs(target, stock_archive, "inspect")["receipt"]
        stock = _merged_model_stock_evidence(stock_receipt, profile)
        if not ordinary._backend_available():
            def verify(staged, trust):
                return _verify_stock_model_files(read_portable_card(staged, profile), trust, stock, profile)

            return verify_model_on_host(image, trusted_key, expected_image_sha256, verify,
                                        output=output, label="BBCtrl stock-backed model")
    elif stock_receipt is not None:
        raise ValueError("Only an authenticated BBCtrl merge receipt can accompany model review")

    def verify(candidate, trust, scratch, _resources):
        provenance = stock if stock is not None else stock_evidence(stock_archive, None, scratch, profile)
        return verify_open_card(candidate, trust, provenance, scratch, profile, expected_image_sha256)

    report = verify_portable_model(image, trusted_key, expected_image_sha256, verify, output=output)
    if output is not None:
        report["full_output_readback"] = True
    return report


def verify_portable_model(image: Path, trusted_key: Path, expected_image_sha256: str, verify,
                          *, output: Path | None = None, key_type=Ed25519PublicKey) -> dict:
    """Stage, verify, and optionally publish an ordinary raw or packed model."""
    if not ordinary._backend_available():
        raise ValueError("model card needs the Linux anchored-file backend")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_image_sha256):
        raise ValueError("independently supplied lowercase image SHA-256 required")
    image = ordinary._canonical(image)
    packed = image.name.endswith(".img.gz")
    if not packed and image.suffix != ".img":
        raise ValueError("choose a direct ordinary .img or .img.gz input")
    if output is not None:
        output = ordinary._canonical(output)
        if output.suffix != ".img" or output.exists():
            raise ValueError("choose a new direct ordinary .img output")

    with ordinary._resources() as resources:
        source_dir = ordinary._Directory(image.parent)
        resources.append(source_dir)
        source = ordinary._File(source_dir, image.name, IMAGE_BYTES + MIB if packed else IMAGE_BYTES)
        resources.append(source)
        trust = serialization.load_pem_public_key(read_file(trusted_key, 4096, resources))
        if not isinstance(trust, key_type):
            raise ValueError("independent public key of the selected model's type required")
        parent = None
        if output is not None:
            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("choose an owned output parent without group or world write permission")

        with tempfile.TemporaryDirectory(prefix=".dcent-bb-model-", dir=parent.path if parent else None) as folder:
            scratch = Path(folder)
            directory = ordinary._Directory(scratch, parent=parent)
            resources.append(directory)
            candidate = source
            if packed or output is not None:
                stream = source.chunks()
                if packed:
                    stream = exact_gzip_chunks(stream, IMAGE_BYTES)
                ordinary._write(directory, "model.img", stream)
                candidate = ordinary._File(directory, "model.img", IMAGE_BYTES)
                resources.append(candidate)
                if not packed and candidate.sha != source.sha:
                    raise ValueError("staged raw model image differs from input")
            manifest, envelope = verify(candidate, trust, scratch, resources)
            source.check()
            if output is not None:
                publish_card(candidate, parent, output.name, resources)
            receipt = card_report(candidate.sha, trust, manifest, envelope, output or image,
                                  "prepare" if output is not None else "verify")
            return {**receipt, "proof_scope": "verified ordinary volatile model media",
                    "input_path": str(image), "input_sha256": source.sha, "input_bytes": source.size,
                    "input_format": "gzip" if packed else "raw", "output_created": output is not None,
                    "device_write_performed": False, "network_contact": "none"}
