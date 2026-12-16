# SPDX-License-Identifier: GPL-3.0-only
"""Shared exact BBCtrl stock-source and RSA recovery verification."""
from __future__ import annotations

import stat
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from dcent_toolbox.bmu import parse_single_bmu, verify_bmu
from dcent_toolbox.bmu.verify import BITMAIN_BBCTRL_ROOT_ID
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.am3_bb_sd_authoring import MIB, P1_START, P2_START, mbr
from dcent_toolbox.core.am3_bb_stock_boot_inputs import (
    _PROFILES as STOCK_PROFILES,
    _authenticate as authenticate_stock,
    process_stock_boot_inputs,
)
from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip
from dcent_toolbox.core.stock_nand_writer_contract import BB_ROOT_PUBKEY_SHA256
from dcent_toolbox.core.uboot_legacy_image import parse_uboot_legacy_image

SECTOR_BYTES = 512
IMAGE_BYTES = P2_START * SECTOR_BYTES
FAT_BYTES = IMAGE_BYTES - P1_START * SECTOR_BYTES
LABEL = "BBCSTOCK"
ROOT_ID = BITMAIN_BBCTRL_ROOT_ID
MODEL_FIELDS = {
    "am3-bb-s19j": ("S19j", b"S19j\0\0\0\0"),
    "am3-bb-s19jpro": ("S19j-P", b"S19j-P\0\0"),
    # This exact signed SD component also occurs in the S19j+ 20221226 merged package.
    "am3-bb-s19j-plus": ("S19j+", bytes.fromhex("ca5eb38ef0497c8f")),
}
BMU_ROLES = ("BOOT.bin", "devicetree.dtb", "uImage", "minerfs.image.gz", "crl.tar.gz", "miner.btm.tar.gz")
OUTER_ROLES = {"devicetree.dtb": "miner", "uImage": "miner", "update.image.gz": "miner", "miner.btm": "root"}


def image_mbr() -> bytes:
    result = bytearray(mbr(1024))
    # Reuse the known BBCtrl p1 extent. OEM recovery uses only this FAT.
    result[462:478] = bytes(16)
    return bytes(result)


def verify_stock_signatures(target: str, roles: dict[str, bytes], scratch: Path) -> dict:
    ramdisk = parse_uboot_legacy_image(roles["update.image.gz"])
    if (ramdisk.os_id, ramdisk.architecture_id, ramdisk.image_type_id, ramdisk.compression_id) != (5, 2, 3, 0):
        raise ValueError("Expected the stock BBCtrl Linux ARM ramdisk wrapper")
    entries = cpio_entries(gunzip(ramdisk.payload, 32 * MIB))
    fields, root = entries.get("etc/bitmain.pub", (None, b""))
    if fields is None or not stat.S_ISREG(fields[1]) or sha256(root).hexdigest() != BB_ROOT_PUBKEY_SHA256:
        raise ValueError("Expected the independently pinned BBCtrl stock public key")

    bmu = scratch / "stock-update.bmu"
    with bmu.open("xb") as output:
        output.write(roles["bin/update.bmu"])
    header = parse_single_bmu(bmu).header
    model, model_field = MODEL_FIELDS[target]
    if header.raw_header[2:10] != model_field or tuple(part.name for part in header.files) != BMU_ROLES:
        raise ValueError("Stock BMU model or component inventory differs")
    report = verify_bmu(bmu, root_keys={ROOT_ID: root}, root_key_ids=[ROOT_ID])
    verified = report.single_bmu
    if (report.overall_status() != "PASS_SINGLE_BMU" or verified is None or not verified.chain_ok()
            or verified.root_key_id != ROOT_ID or bmu.read_bytes() != roles["bin/update.bmu"]):
        raise ValueError("Stock BBCtrl BMU signature chain or exact snapshot differs")

    signing_keys = {"miner": serialization.load_pem_public_key(header.miner_pem),
                    "root": serialization.load_pem_public_key(root)}
    if not all(isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048 for key in signing_keys.values()):
        raise ValueError("Expected RSA-2048 BBCtrl public keys")
    for name, signer in OUTER_ROLES.items():
        try:
            signing_keys[signer].verify(roles[name + ".sig"], roles[name], padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as error:
            raise ValueError(f"Stock detached signature differs: {name}") from error
    return {"oem_public_key_sha256": BB_ROOT_PUBKEY_SHA256,
            "bmu_model": model,
            "bmu_verified_components": list(BMU_ROLES), "bmu_master_signature_verified": True,
            "outer_detached_signatures_verified": OUTER_ROLES}


@contextmanager
def held_stock_inputs(target: str, archive: Path, exported: Path | None = None):
    archive = ordinary._canonical(archive)
    with ordinary._resources() as resources:
        parent = ordinary._Directory(archive.parent)
        resources.append(parent)
        original = ordinary._File(parent, archive.name, 32 * MIB)
        resources.append(original)
        if exported is None:
            profile = STOCK_PROFILES[target]
            receipt, members = authenticate_stock(original, profile)
            roles = {path: members[name] for path, name in receipt["stock_sd_paths"].items()}
            yield receipt, roles, original.check
            original.check()
            return

        exported = ordinary._canonical(exported)
        result = process_stock_boot_inputs(target, archive, "verify", exported)
        receipt = result["receipt"]
        if receipt["source_archive"] != {"bytes": original.size, "sha256": original.sha}:
            raise ValueError("Original stock archive differs from its verified export")
        directory = ordinary._Directory(exported)
        resources.append(directory)
        roles, opened = {}, []
        for path, name in receipt["stock_sd_paths"].items():
            expected = receipt["files"][name]
            held = ordinary._File(directory, name, expected["bytes"])
            resources.append(held)
            opened.append(held)
            body = b"".join(held.chunks())
            if {"bytes": len(body), "sha256": sha256(body).hexdigest()} != expected:
                raise ValueError(f"Stock export changed after verification: {name}")
            roles[path] = body

        def check_sources():
            original.check()
            directory.check()
            for role in opened:
                role.check()

        check_sources()
        yield receipt, roles, check_sources
        check_sources()
