# SPDX-License-Identifier: GPL-3.0-only
"""Independent signed S17e/T17e SD reader; regular files only, no device I/O.

S17e boot compatibility grants no T17e identity. The PS filesystem decoder is
shared; FPGA pins, DMA, runtime identity and target remain this family's own.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import struct
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import bm1391_sd_media as ps
from . import current_native_release as current
from .flattened_device_tree import FdtLimits, parse_fdt
from .native_sd_ext2_reviews import reviewed_supervisor
from .native_sd_image import _unique
from .zynq_native_sd_card import _snapshot

SCHEMA = "dcentos.bm1396_sd_image_manifest.v1"
TARGETS = ("am2-t17e", "am2-s17e")
DATA_UUIDS = {"am2-t17e": "05a12990-c502-55c4-9c41-55bb24a23de8",
              "am2-s17e": "2be50b10-0f74-508a-b439-faf6885c2478"}
IMAGE_BYTES = 526336 * 512
PARTITIONS = ((2048, 131072, 0x0c), (133120, 262144, 0x83), (395264, 131072, 0x83))
BOOT_NAMES = ("BOOT.BIN", "uImage", "devicetree.dtb", "bm1396-system.bin", "bm1396-fabric.itb", "uEnv.txt")
BITSTREAM_SHA256 = "39109da8ab92a08842141bd960d70987a47f368c9529c124540dce71c4098195"
SOURCE_PINS = {
    "BOOT.BIN": (2735664, "8ddf0498b19949fcf52cb186c5e31dfb27c06e410817c9193424a44604736648"),
    "uImage": (4006832, "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f"),
    "bm1396-system.bin": (2083744, BITSTREAM_SHA256),
}
# The exact signed stock PS DTB is shared. Its FPGA identity is independently above.
STOCK_PROPERTIES_SHA256 = "2588af90719d6226661823af40877f9f2889e29bcd77f6343a23438de55b97f4"
STOCK_NODE_PATHS_SHA256 = "3a13fbf232759f89eb0b6a7fe5188f2a9aa2098270aff6365fe580288715a2a9"
ENV_PINS = {"am2-t17e": "f33b4c03e5dbd1399435a52c0da7079fa4a310d0d09231f07dbe11bf94b9f143",
            "am2-s17e": "29c899a1db46b552bb8727c67dee556194542e56c71488fafd25349b2ae6a5e1"}

# Audited original 0.9.0 and development 0.10.0 roots, including the
# public-carrier rebuilds with the same audited startup supervisors.
# Other signed roots remain eligible for inspection under their selected key.
BUNDLED_ROOTS = {
    "am2-s17e": {
        "8475da82ab7325332427af1a0801701fcd56621d699d6e1be66731786bf21a4e": "8df9b1a87dc120c078a619feb05b6b43caa5a4e0fefbaddd0b6483857ae7db10",
        "c4e04496253f6b4b2e7da78a4c73347f2e6ad5dbf68d2d1c58d1840dd409e705": "f9b1ca2f8a998ab38d771555a75efa0cc79c911c19035586cbb4af597110a9d9",
        "35f25dc6018b405887a608239c405bd928d7df048cf3d7d199fb5e2c85fb6a76": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
        "3048a6cb4f4a8c5c8034564ef3d87dd0798e25f32586efb533a86611c2541d0c": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
        "97794185dc5d05af52270226cde85ba6ed87daf0404a037905ca9aa9fa28e6fc": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
        "0b736b8d3e41f3f57cc78a4d10b19e502e8702949e43cc78cc2b95c634c0e612": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
    },
    "am2-t17e": {
        "813c41f77044d9408248be3a1d9f5980af08f96f31aa2e965fab76a864eb8a98": "8df9b1a87dc120c078a619feb05b6b43caa5a4e0fefbaddd0b6483857ae7db10",
        "65544139f4eb49b2113124ed415e1eefa54cfc6f1ee1fb22d87ef5ed859a13d0": "f9b1ca2f8a998ab38d771555a75efa0cc79c911c19035586cbb4af597110a9d9",
        "b9fdde2fd5db642c724275d4f5c1dbf58d20f49422d4ca8877ce92502abb5033": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
        "5e51a58f1810aad36eb3ea6094756e94fd656f627a90a75df20ff94d415a59a2": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
        "6ccd2421e747e118177e45083cd96ff01c7405904bc4692c2f6c6576a83d3e21": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
        "ebdd25626e677e743f89e4742b5cd2470c6dcbff7fcf1ee19b7732ff0aed6981": "cfbf56470f5bed734d27cbe36f10d3b3b43abaf0c996335eef1b489631d6e3d8",
    },
}


class Bm1396AuthenticationError(ValueError):
    """The selected trusted key did not verify the actual signed BM1396 bytes."""


def bundled_daemon_selection(root, target, *, root_artifact):
    if (target not in BUNDLED_ROOTS or not isinstance(root_artifact, dict)
            or root_artifact.get("bytes") != 134217728):
        return None
    supervisor = "etc/init.d/S82dcentrald"
    expected = BUNDLED_ROOTS[target].get(root_artifact.get("sha256"))
    if expected is None:
        expected = reviewed_supervisor(target, root_artifact)
    if expected is None:
        return None
    body = root.read(supervisor)
    if sha(body) != expected:
        return None
    return {"schema": "dcentos.native-daemon-selection/v1", "board_target": target,
            "immutable_root": {"artifact": "rootfs.ext2", **root_artifact},
            "supervisor": {"path": supervisor, **current.pin(body)},
            "selected_daemon_path": "/usr/local/bin/dcentrald",
            "stored_data_daemon_selected": False, "retained_compat_eligibility_required": True,
            "operator_config_path": "/data/dcentrald.toml",
            "fallback_config_path": "/etc/dcentrald.toml"}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fat32_files(raw: bytes, *, allow_operator_key=False):
    return ps._fat32_files(raw, label=b"DCENT1396", boot_names=BOOT_NAMES,
                          allow_operator_key=allow_operator_key)


class ExtFiles(ps._ExtFiles):
    def __init__(self, raw: bytes, *, data=False):
        super().__init__(raw, data=data, root_label=b"DCENT_BM1396_RT", data_label=b"DCENT_BM1396_DT")


def boot_identity(files, target):
    for name, (size, digest) in SOURCE_PINS.items():
        if len(files[name]) != size or sha(files[name]) != digest:
            raise ValueError("exact independently pinned BM1396 boot input differs: "+name)
    boot = files["BOOT.BIN"]
    pointer = struct.unpack_from("<I", boot, 0x9c)[0]
    header = struct.unpack_from("<16I", boot, pointer+64)
    if (sum(header) & 0xffffffff != 0xffffffff or header[5]*4 != 104256 or
            header[0]*4 != 2083744 or boot[104256:2188000] != files["bm1396-system.bin"]):
        raise ValueError("BM1396 resident FPGA partition differs")
    fit = parse_fdt(files["bm1396-fabric.itb"], limits=FdtLimits(max_total_bytes=4*1024*1024, max_property_bytes=3*1024*1024))
    if (fit.require_property("/images/bm1396-raw", "data") != files["bm1396-system.bin"] or
            fit.require_property("/images/bm1396-raw/hash-1", "algo") != b"sha256\0" or
            fit.require_property("/images/bm1396-raw/hash-1", "value") != bytes.fromhex(BITSTREAM_SHA256)):
        raise ValueError("BM1396 FIT raw payload/hash differs")
    if sha(files["uEnv.txt"]) != ENV_PINS[target]:
        raise ValueError("target-specific BM1396 SD boot commands differ")
    dt = parse_fdt(files["devicetree.dtb"])
    properties = {node.path+":"+prop.name: prop.value for node in dt.nodes for prop in node.properties}
    def cells(*values): return struct.pack(">"+"I"*len(values), *values)
    watchdog = "/amba@0/watchdog@f8005000:"
    additions = {watchdog+"compatible": b"cdns,wdt-r1p2\0", watchdog+"clocks": cells(2, 45),
                 watchdog+"interrupt-parent": cells(3), watchdog+"interrupts": cells(0, 9, 1),
                 watchdog+"reg": cells(0xf8005000, 0x1000), watchdog+"timeout-sec": cells(60),
                 watchdog+"reset-on-timeout": b"", "/reserved-memory:#address-cells": cells(1),
                 "/reserved-memory:#size-cells": cells(1), "/reserved-memory:ranges": b"",
                 "/reserved-memory/bm1396-dma@f000000:reg": cells(0xf000000, 0x1000000),
                 "/reserved-memory/bm1396-dma@f000000:compatible": b"dcent,bm1396-stock-fpga-dma\0",
                 "/reserved-memory/bm1396-dma@f000000:no-map": b""}
    for name, value in additions.items():
        if properties.pop(name, None) != value:
            raise ValueError("exact BM1396 watchdog/DMA property differs: "+name)
    old_nodes = {node.path for node in dt.nodes} - {"/amba@0/watchdog@f8005000", "/reserved-memory", "/reserved-memory/bm1396-dma@f000000"}
    if sha(json.dumps(sorted(old_nodes), separators=(",", ":")).encode()) != STOCK_NODE_PATHS_SHA256:
        raise ValueError("unrelated BM1396 source DT nodes differ")
    encoded = json.dumps({name: value.hex() for name, value in properties.items()}, sort_keys=True, separators=(",", ":")).encode()
    if sha(encoded) != STOCK_PROPERTIES_SHA256 or dt.reservations:
        raise ValueError("unrelated BM1396 source DT properties/reservations differ")


def native_contents(raw: bytes, target: str):
    if target not in TARGETS:
        raise ValueError("exact S17e or T17e target required; no sibling aliases")
    parts = current.exact_parts(raw, {"image_bytes": IMAGE_BYTES, "partitions": PARTITIONS})
    boot = fat32_files(parts[0])
    boot_identity(boot, target)
    root, data = ExtFiles(parts[1]), ExtFiles(parts[2], data=True)
    names = data.entries(2)
    if (root.uuid == data.uuid or data.uuid != DATA_UUIDS[target]
            or set(names) != {".", "..", "lost+found"} or names["."] != 2 or names[".."] != 2
            or set(data.entries(names["lost+found"])) != {".", ".."}):
        raise ValueError("BM1396 requires pristine separate target-specific SD data")
    identity = {"board_family": "am2", "platform": "zynq-bm1396-stock",
                "bm1396-root-uuid": root.uuid, "bm1396-data-uuid": data.uuid,
                "bm1396-bitstream.sha256": BITSTREAM_SHA256}
    artifacts = {**boot, "rootfs.ext2": parts[1], "data.ext4": parts[2]}
    return current.Root(root), identity, artifacts, {"root_uuid": root.uuid, "data_uuid": data.uuid}


def inspect_embedded_runtime(raw: bytes, target: str, *, version: str | None, channel: str, key):
    """Read actual root bytes and inner signature; outer release admission is separate."""
    if target not in TARGETS or channel != "beta":
        raise ValueError("exact registered S17e or T17e Beta media required")
    root, identity, artifacts, filesystem_ids = native_contents(raw, target)
    manifest = root.read(current.RUNTIME_MANIFEST, 4096)
    if version is None:
        version = current.signed_runtime.manifest_document(manifest)["version"]
    observed = current._root_policy(root, target, version, identity, required_startup=(
        "etc/init.d/S12fpga_identity", "etc/init.d/S45persistent", "etc/init.d/S46bm1396_ssh",
        "etc/init.d/S70dcentos-discovery",
        "usr/libexec/dcentos/bm1396-fabric-identity.sh", "usr/libexec/dcentos/bm1396-sd-ready.sh"))
    # Shared FPGA payloads cannot select sibling factory geometry. Inspect the
    # selected model's actual configuration, without freezing unrelated tuning
    # or presentation fields to a copied whole-file envelope.
    mining = tomllib.loads(root.read("etc/dcentrald.toml", 65536).decode())["mining"]
    model, count = {"am2-t17e": ("t17e", 78), "am2-s17e": ("s17e", 135)}[target]
    frequency = mining.get("frequency_mhz")
    if (mining.get("model") != model or mining.get("serial_chip_type") != "BM1396"
            or type(mining.get("serial_chip_count")) is not int or mining["serial_chip_count"] != count
            or type(frequency) is not int
            or not (frequency == 300 if target == "am2-t17e" else 55 <= frequency <= 530)):
        raise ValueError("exact BM1396 model, population and source frequency profile required")
    signature = root.read(current.RUNTIME_SIGNATURE, 64)
    runtime = current.runtime_identity(root.read(current.DAEMON, current.MAX_ELF, links=2), manifest,
        signature, target, version, channel, key, "board-default", root=root)
    return {"runtime": observed, "runtime_manifest": runtime, **filesystem_ids,
            "daemon_selection": bundled_daemon_selection(root, target,
                root_artifact=current.pin(artifacts["rootfs.ext2"]))}, artifacts, manifest, signature


def validate_bm1396_image(path: Path, target: str, *, version: str, channel: str, pubkey: Path) -> dict:
    """Verify exact boot/root/data and actual inner/outer signatures with a trusted key.

    The caller supplies its trusted release key explicitly. A key bundled next to
    an image is never discovered or promoted to a trust anchor automatically.
    """
    try:
        return _validate(path, target, version, channel, pubkey)
    except InvalidSignature as error:
        raise Bm1396AuthenticationError(
            "BM1396 signature verification failed against the selected trusted release key. "
            "For an intended historical release, explicitly select its independently trusted "
            "PUBLIC key with DCENT_RELEASE_PUBKEY_FILE, or use sdcard bm1396 inspect --pubkey. "
            "An adjacent image key is not trusted automatically.") from error
    except (struct.error, EOFError) as error:
        raise ValueError("invalid BM1396 native image/signature: " + str(error)) from error


def _validate(path, target, version, channel, pubkey):
    if target not in TARGETS or channel != "beta":
        raise ValueError("exact registered S17e or T17e Beta media required")
    if version is None:
        raise ValueError("expected BM1396 release version required")
    path = Path(path).absolute()
    key = serialization.load_pem_public_key(_snapshot(Path(pubkey), 16384))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("explicit trusted Ed25519 key required")
    metadata = _snapshot(Path(str(path) + ".manifest.json"), 1024**2)
    document = json.loads(metadata, object_pairs_hook=_unique)
    raw = _snapshot(path, IMAGE_BYTES)
    expected = {"schema": SCHEMA, "board_target": target, "target": target + "-sd-standalone",
                "image": path.name, "image_size_bytes": IMAGE_BYTES, "image_sha256": sha(raw),
                "install_scope": "external_media_boot", "requires_sd_present": True,
                "nand_writes": False, "physical_qualification": "pending", "boot_artifacts_complete": True}
    if not isinstance(document, dict) or any(type(document.get(name)) is not type(value) or document[name] != value for name, value in expected.items()):
        raise ValueError("exact complete selected BM1396 image manifest required")
    if document.get("allow_incomplete", False) is not False:
        raise ValueError("incomplete BM1396 media refused")
    outer = _snapshot(Path(str(path) + ".sig"), 64)
    if len(outer) != 64:
        raise ValueError("raw outer signature required")
    key.verify(outer, raw)
    embedded, artifacts, manifest, signature = inspect_embedded_runtime(raw, target,
        version=version, channel=channel, key=key)
    filesystem_ids = {name: embedded[name] for name in ("root_uuid", "data_uuid")}
    if document.get("artifacts") != {name: current.pin(value) for name, value in artifacts.items()}:
        raise ValueError("BM1396 final boot/root/data bytes differ from image manifest")
    partitions = [{"index": i + 1, "start_sector": start, "sectors": count, "type": kind}
                  for i, (start, count, kind) in enumerate(PARTITIONS)]
    if document.get("partitions") != partitions or any(document.get(name) != value for name, value in filesystem_ids.items()):
        raise ValueError("BM1396 actual partition/UUID identity differs")
    if (manifest != _snapshot(Path(str(path) + ".runtime-image.json"), 4096)
            or signature != _snapshot(Path(str(path) + ".runtime-image.sig"), 64)):
        raise ValueError("exported runtime metadata differs from the actual BM1396 root")
    if _snapshot(Path(str(path) + ".manifest.json"), 1024**2) != metadata:
        raise ValueError("BM1396 image manifest changed during inspection")
    return {"schema": SCHEMA, "board_target": target, "image_path": str(path), "image_sha256": sha(raw),
            "manifest_path": str(path) + ".manifest.json", "manifest_sha256": sha(metadata),
            "image_bytes": len(raw), "version": version, "channel": channel,
            "hardware_recipe": "board-default",
            "qualified_full_candidate": True, "release_authentication_verified": True,
            "independent_boot_and_root_verified": True, **embedded, "physical_qualification": "pending", "requires_sd_present": True,
            "nand_writes": False, "network_contact": "none", "device_contact": "none"}
