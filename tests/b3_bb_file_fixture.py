"""Inert, dialect-distinct ordinary files for the BB producer/reader contract."""
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import zlib

from dcent_toolbox.core import am3_bb_nand_transaction as tx
from dcent_toolbox.core import am3_bb_recovery_ramdisk as ramdisk
from tests import test_am3_bb_nand_transaction as baseline
from tests.test_am3_bb_recovery_ramdisk import newc, runtime_members


ROOT = Path(__file__).resolve().parents[3]
LAYOUTS = ("stock-bbctrl-12part", "luxos-bb-nvdata-rootfs")
PUBLICATION = ROOT / "projects/dcent-toolbox/build/b3-file-capsules"


def public_fixture():
    path = Path(__file__).parent / "fixtures/b3_bb_detached_signatures.json"
    return json.loads(path.read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def loader(layout):
    body = b"DCENT ordinary-file loader fixture: " + layout.encode("ascii")
    header = struct.pack(">7I4B32s", 0x27051956, 0, 1, len(body), 0x80800000, 0,
                         zlib.crc32(body), 17, 2, 5, 0, b"B3 fixture")
    return header[:4] + struct.pack(">I", zlib.crc32(header)) + header[8:] + body


def source_selector(layout):
    command = f"run fixture_{layout.split('-')[0]}"
    args = f"console=ttyO0,115200n8 fixture={layout}"
    body = f"bootcmd={command}\0bootargs={args}\0b3_fixture=1\0\0".encode("ascii").ljust(tx.ERASE - 4, b"\0")
    return struct.pack("<I", zlib.crc32(body)) + body, command, args


def components(layout):
    packed = newc(runtime_members())
    helper = next(data for name, _, data in runtime_members() if name == ramdisk.HELPER)
    runtime = ramdisk.inspect_runtime(packed, expected_helper_sha256=sha(helper))
    members = {"transition/stage1.sh": b"#!/bin/sh\nexit 99\n",
               tx.PAYLOADS["kernel"]: baseline.uimage(layout.encode("ascii"), 2),
               tx.PAYLOADS["fdt"]: baseline.dtb(),
               tx.PAYLOADS["ramdisk"]: baseline.uimage(packed, 3)}
    recovery = {name: members["payload/" + name.split("/")[1]] for name in tx.RECOVERY_FILES}
    _, command, args = source_selector(layout)
    image = loader(layout)
    plan = {"schema": tx.BOOT_PLAN_SCHEMA, "source_layout": layout,
            "bootloader_image_sha256": sha(image),
            "bootloader_sha256": sha(image.ljust(tx.SIZES[4], b"\xff")),
            "source_bootcmd_sha256": sha(command.encode()), "source_bootargs_sha256": sha(args.encode()),
            "model": baseline.MODEL, "compatible": baseline.COMPATIBLE, "console": "ttyO0",
            "sd_recovery_files": {key: sha(data) for key, data in recovery.items()}}
    return plan, members, recovery, runtime


def producer_args(directory, layout, members):
    directory.mkdir(mode=0o700)
    args = ["--board-target", tx.BB_NAND_TARGET, "--version", "b3-file-fixture",
            "--source-layout", layout, "--migration-scope", "ordinary-file-restore",
            "--post-install-artifact", "B3-file-fixture", "--json"]
    for name, data in members.items():
        path = directory / name.split("/")[-1]
        path.write_bytes(data)
        args.extend(["--stage1", str(path)] if name == "transition/stage1.sh"
                    else ["--member", f"{name}={path}"])
    return args


def publish_bytes(target, data):
    """A concurrent reader sees a complete fixture, including during a rerun."""
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as pending:
        staging = Path(pending.name)
        try:
            pending.write(data)
            pending.flush()
            staging.replace(target)
        finally:
            staging.unlink(missing_ok=True)


def publish_receipt(directory, capsule, public, manifest, runtime):
    """Publish the product and public reader evidence under its authenticated hash."""
    product = capsule.read_bytes()
    digest = sha(product)
    out = directory / digest
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    admission = {
        "capsule_sha256": digest, "trusted_public_sha256": sha(public),
        "loader_substitution": "fixture-only reader process", "runtime": runtime,
        "source_layout": manifest["bb_boot_plan"]["source_layout"],
        "scope": "ordinary files with synthetic original selector and loader",
    }
    publish_bytes(out / "capsule.tar.gz", product)
    publish_bytes(out / "public.hex", public.hex().encode())
    for name, document in (("manifest.json", manifest), ("admission.json", admission)):
        publish_bytes(out / name, (json.dumps(document, indent=2) + "\n").encode())
    return digest
