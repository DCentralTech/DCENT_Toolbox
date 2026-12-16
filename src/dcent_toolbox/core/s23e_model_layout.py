# SPDX-License-Identifier: GPL-3.0-only
"""Shared layout and ordinary-file I/O for the signed S23e U2H QEMU model."""
from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from . import current_sd_copy as ordinary
from .flattened_device_tree import parse_fdt
from .s23e_sd_inputs import _need as need

EPOCH = 1700000000
BOOTARGS = ('mem=240M console=ttyPS0,115200 root=/dev/ram0 rootfstype=ext2 '
            'ramdisk_size=32768 ro init=/bin/management-init')
STOCK_ROLE_PINS = {
    "kernel": (4057240, "7719391a2c3893ae0dd4b8fe45c9998bf56b843187233332af5f59d443923e87"),
    "dtb": (8014, "47e56969ce80ae9b1374aea555bf49d3c47637c6207ee33d70a20e7f214e45c0"),
}

SCHEMA = "dcentos.s23e-u2h-zynq-qemu-sd/v1"
IMAGE_NAME = "qemu-model-sd.raw"
LOADER_NAME = "qemu-model-u-boot.bin"
CONTROL_NAME = "qemu-model-control.dtb"
PUBLIC_KEY_NAME = "qemu-test-only-fit.pub"
RECEIPT_NAME = "QEMU-MODEL.json"
FIT_NAME = "sdboot.itb"
FIT_KEY = "s23e-qemu-only"
FIT_CONFIGURATION = "qemu-model"
SECTOR_BYTES = 512
BOOT_START = 2048
DATA_START = 133120
BOOT_OFFSET = BOOT_START * SECTOR_BYTES
DATA_OFFSET = DATA_START * SECTOR_BYTES
CARD_BYTES = 128 * 1024**2
RUNTIME_FILES = ("stock-kernel.zImage", "devicetree.dtb", "runtime.ext2.gz", "BOOTARGS.txt")
OUTPUT_FILES = (IMAGE_NAME, LOADER_NAME, CONTROL_NAME, PUBLIC_KEY_NAME, "BOOTARGS.txt")

# Independent upstream 2025.10 QEMU loader, its ZC706 control DTB, and the
# companion x86_64 host verifier from the qualified source-build recipe.
MODEL_PINS = {
    "model_loader": (819760, "5a6275f4ff77425803c19de8c3877a260d54d4f418ed1aecce4502ab41006f07"),
    "model_control": (19680, "9b3967d00dda6f8efea5661f8cd78374192bb63da1a1f4c23386b52f47408e22"),
    "model_fit_checker": (411848, "f094e69c12aae7391610329b1e497fa8b442ad480f0ab6e4ad4d1cd916daa591"),
    "model_data_fixture": (CARD_BYTES, "f427abe622bb19ba682eb62bb0fff1e114a99fbcc3850ba760886a615123c0a5"),
}

def _digest_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024**2), b""):
            digest.update(chunk)
    return {"bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def _run(work, *argv):
    environment = {**os.environ, "LC_ALL": "C", "SOURCE_DATE_EPOCH": str(EPOCH)}
    try:
        return subprocess.run(argv, cwd=work, env=environment, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60, check=True).stdout
    except subprocess.CalledProcessError as error:
        detail = (error.stderr or error.stdout).decode(errors="replace").strip()[-2048:]
        raise ValueError(f"{Path(argv[0]).name} failed with status {error.returncode} ({detail})") from error


def _owned(directory):
    info = os.fstat(directory.fd)
    need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                 "Use an owned directory without group or world write permission")
    directory.check()


def _capture(source, expected, destination, resources):
    source = ordinary._canonical(source)
    directory = ordinary._Directory(source.parent)
    resources.callback(directory.close)
    size, sha256 = expected["bytes"], expected["sha256"]
    held = ordinary._File(directory, source.name, size)
    resources.callback(held.close)
    need((held.size, held.sha) == (size, sha256), f"Qualified input bytes differ for {destination.name}")
    with destination.open("xb") as target:
        for chunk in held.chunks():
            target.write(chunk)
    need(_digest_file(destination) == expected, f"Input snapshot readback differs for {destination.name}")
    held.check()
    return held


def _verify_fit_key(work, key_name=FIT_KEY):
    tree = parse_fdt((work / CONTROL_NAME).read_bytes())
    public = load_pem_public_key((work / PUBLIC_KEY_NAME).read_bytes())
    return _verify_fit_control_key(tree, public, key_name)


def _verify_fit_control_key(tree, public, key_name):
    key_node = f"/signature/key-{key_name}"
    keys = [node.path for node in tree.nodes if node.path.startswith("/signature/")]
    need(keys == [key_node], "Exactly one required QEMU model FIT key is required")
    need(tree.ascii_string(key_node, "required") == "conf"
         and tree.ascii_string(key_node, "key-name-hint") == key_name
         and tree.ascii_string(key_node, "algo") == "sha256,rsa2048"
         and tree.u32_cells(key_node, "rsa,num-bits") == (2048,),
         "QEMU control DTB must require the exact RSA-2048 FIT configuration key")
    need(isinstance(public, rsa.RSAPublicKey) and public.key_size == 2048, "RSA-2048 model key required")
    numbers = public.public_numbers()
    for name, value, size in (
        ("modulus", numbers.n, 256),
        ("exponent", numbers.e, 8),
        ("r-squared", (1 << 4096) % numbers.n, 256),
        ("n0-inverse", -pow(numbers.n, -1, 1 << 32) % (1 << 32), 4),
    ):
        need(tree.require_property(key_node, f"rsa,{name}") == value.to_bytes(size, "big"),
             f"QEMU control DTB {name} differs from the test public key")
    return public


def _copy_extent(source, target, length):
    while length:
        count = min(length, 1024**2)
        chunk = source.read(count)
        need(len(chunk) == count, "Short ordinary SD extent")
        target.write(chunk)
        length -= count


def _publish(parent, output, work, files, report, resources, *, receipt_name=RECEIPT_NAME):
    need(receipt_name not in files, "Receipt name collides with a media artifact")
    body = ordinary._encoded(report)
    (work / receipt_name).write_bytes(body)
    expected = {**files, receipt_name: _digest_file(work / receipt_name)}
    staging = ordinary._Directory(work)
    resources.callback(staging.close)
    parent.check()
    os.mkdir(output.name, 0o700, dir_fd=parent.fd)
    directory = ordinary._Directory(output, parent=parent)
    resources.callback(directory.close)
    created, published = {}, []
    try:
        # Each link publishes only a complete checked file, without overwriting
        # an existing name. Remove the private staging link before readback.
        for name, pin in expected.items():
            original = ordinary._File(staging, name, pin["bytes"])
            resources.callback(original.close)
            need((original.size, original.sha) == (pin["bytes"], pin["sha256"]),
                         f"Staged publication bytes differ for {name}")
            os.fsync(original.fd)
            if name == receipt_name:
                os.fsync(directory.fd)
                os.fsync(parent.fd)
            os.link(name, name, src_dir_fd=staging.fd, dst_dir_fd=directory.fd, follow_symlinks=False)
            created[name] = os.fstat(original.fd)
            os.unlink(name, dir_fd=staging.fd)
            copied = ordinary._File(directory, name, pin["bytes"])
            resources.callback(copied.close)
            published.append(copied)
            need(os.path.samestat(created[name], os.fstat(copied.fd))
                         and (copied.size, copied.sha) == (pin["bytes"], pin["sha256"]),
                         f"Published readback differs for {name}")
        os.fsync(directory.fd)
        os.fsync(parent.fd)
        for item in published:
            item.check()
        need(set(os.listdir(directory.fd)) == set(expected), "Published artifact namespace differs")
    except BaseException:
        # Revoke only the inodes published by this operation.
        directory.check()
        for name, owned in reversed(list(created.items())):
            try:
                current = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
                if os.path.samestat(current, owned):
                    os.unlink(name, dir_fd=directory.fd)
            except FileNotFoundError:
                pass
        if not os.listdir(directory.fd):
            os.rmdir(output.name, dir_fd=parent.fd)
        os.fsync(parent.fd)
        raise
