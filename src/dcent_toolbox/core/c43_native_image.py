# SPDX-License-Identifier: GPL-3.0-only
"""Exact C43 S9 SE/S9k complete native SD consumer; regular files only.

Binary readers are derived from the independently tested BM1391 parser, with
explicit C43 labels and independent boot/startup/runtime/root authority. Input
bytes and manifests are never relabelled to pass a different family consumer.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import uuid

from dcent_toolbox.core.ext2_image import analyze_ext2_image
from dcent_toolbox.core.flattened_device_tree import FdtLimits, parse_fdt
from dcent_toolbox.core.native_sd_image import _open_regular, _regular, _unique

SCHEMA = "dcentos.c43_sd_image_manifest.v1"
TARGETS = frozenset({"am1-s9se", "am1-s9k"})
IMAGE_BYTES = 526336*512
PARTITIONS = ((2048, 131072, 0x0c), (133120, 262144, 0x83), (395264, 131072, 0x83))
# SD-ADV-M5 law: this inventory deliberately carries NO ramdisk file. The
# stock C43 bootloader's SD fallback (nandboot_sd) fatloads kernel+dtb+
# RAMDISK from mmc 0 (boot_rail_atlas.json, the xilinx-zynq-c43 evidence
# row: kernel@0x2000000, dtb@0x1a00000, ramdisk@0x2800000); our card boots
# its root from partition 2 instead (root=/dev/mmcblk0p2 ro rootwait
# rootfstype=ext2; uenvcmd bootm 0x02000000 - 0x03000000), so that stock
# fallback path is INTENTIONALLY DEAD on our media. Do not "complete" the
# stock contract by inventing a ramdisk: the primary uEnv import is the
# only supported boot path, and the validation result records this
# divergence (stock_ramdisk_fallback) instead of hiding it.
BOOT_NAMES = ("BOOT.BIN", "uImage", "devicetree.dtb", "c43-system.bin", "c43-fabric.itb", "uEnv.txt")
STOCK_RAMDISK_FALLBACK = "intentionally_absent_root_is_mmcblk0p2"
ARTIFACT_NAMES = frozenset((*BOOT_NAMES, "rootfs.ext2", "data.ext4"))
OPERATOR_PUBLIC_KEY = "DCENT_SSH_KEY.pub"
BITSTREAM_SHA256 = "1681558e124de9a3721bf4fe4b885ba9a122d2a9f2a4d7e0f560824d95cdd6cc"
RAW_FPGA_SHA256 = BITSTREAM_SHA256
SOURCE_PINS = {"BOOT.BIN": (2752048, "e7353cb4a4b06434f3fc36b203fb0c794c54dc70491d319c23b0df3bfdaab222"),
               "uImage": (4006832, "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f"),
               "c43-system.bin": (2083744, BITSTREAM_SHA256)}
STOCK_PROPERTIES_SHA256 = "2588af90719d6226661823af40877f9f2889e29bcd77f6343a23438de55b97f4"
STOCK_NODE_PATHS_SHA256 = "3a13fbf232759f89eb0b6a7fe5188f2a9aa2098270aff6365fe580288715a2a9"
# Actual C43 checkpoint15 software-composition review, with all authority sets
# empty during inspection: evidence/i02/c43-actual-artifact-review-v1.json.
# This does not establish idle-boot electrical safety, physical mining or signing.
REVIEWED_RUNTIME_PINS: dict[str, dict] = {
    "dcentrald": {"bytes": 26420952, "sha256": "6659798b7316ff2e95ed9307ed4495790c9680df3b9ed392d85493363c079048"},
    "dcentos-init": {"bytes": 465556, "sha256": "43eb43dcedb44177aec1e501ff5af19f42669bc1870cdcedcc50630c22b324b3"},
    "dcentos-discovery": {"bytes": 1011180, "sha256": "72b1a5fa09d4dd04d137c5329d6f8484359182d3e1f3099060837dd81ae88369"},
}
# Actual card18 review with new authority empty: c43-actual-artifact-review-v2.json.
# Keep checkpoint15 for its immutable recovery and data-preserving update source.
REVIEWED_RUNTIME_PINS_CHECKPOINT18: dict[str, dict] = {
    "dcentrald": {"bytes": 26539736, "sha256": "3f2ae2e78bd4d6092b2bae74e9a705f71efa605dbae5c3bc7218189b3ebb855c"},
    "dcentos-init": {"bytes": 465556, "sha256": "8bd588e08caa881e0fcfcd56193f45bd5dc9de9f3dc9b56b8769dd17e740af79"},
    "dcentos-discovery": {"bytes": 1011180, "sha256": "be5ebc6a5c739607e6914e39aad3292fb4d85a7217688242aec160334f434ced"},
}
REVIEWED_ROOT_PINS: dict[str, tuple[dict, ...]] = {
    "am1-s9se": (
        {"bytes": 134217728, "sha256": "7698994f05939b41e46682e93abc1493277d6457cd01fb6edd896ee63b75e1bc", "runtime": REVIEWED_RUNTIME_PINS},
        {"bytes": 134217728, "sha256": "15567f78096f264b9f413120fabcc93ba17234e282aadea97baac932d52c21bc", "runtime": REVIEWED_RUNTIME_PINS_CHECKPOINT18},
    ),
    "am1-s9k": (
        {"bytes": 134217728, "sha256": "1c82c4277cab8994e7ceb6f7807b8524490fbd9f68a7186a2fa12c4976d75a40", "runtime": REVIEWED_RUNTIME_PINS},
        {"bytes": 134217728, "sha256": "75e90205fb3570eb49296021ed8b74483f5073adab4c8318ec0c3522b41edb4d", "runtime": REVIEWED_RUNTIME_PINS_CHECKPOINT18},
    ),
}
DATA_UUIDS = {'am1-s9se': 'a970508d-8427-5998-a732-08c4de3afe1a', 'am1-s9k': '98a814e9-3a2f-58a9-bd93-f6b9cc1fd4a6'}
ENV_PINS = {'am1-s9se': '46d863dfd40820f682909bb76b7fc904b2d1a3e2af2bece05c997bf56316cd3f', 'am1-s9k': '46d863dfd40820f682909bb76b7fc904b2d1a3e2af2bece05c997bf56316cd3f'}
CONFIG_PINS = {'am1-s9se': ('cd26b34eedeef99ac04d453737b88565d87e9b3893797b0f60588ffaf46d3fc0', '50e501c6b74ca7b55d00651b106be67f3bc43f861e3dbd8a882d9040a240c17a'), 'am1-s9k': ('6ad904afc43f53904a7b7cf6c208c7be93b09d16433f2caf3d58fdf8155d284f', '96aa2f77bdae1a5f048323f12d08ef965f99c4d67a5b9b60de678806127bf39f')}
SOURCE_HOOKS = {
    "etc/dcentos-early-init.sh": "ab3acc16b3afc9d56564690d3860df40332648ef3765d22641fc41f0f72a2e40",
    "etc/default/dropbear": "e8d2a937c1389d96eca344adee7a1ec87dd76a8c69b406e492181731c467368f",
    "etc/init.d/S12fpga_identity": "acbd4435300412d71d9168f7a913e6cd503e764ddc6283022c320b71d8d1902d",
    "etc/init.d/S45persistent": "ac98fc75251620271ef7cc9cb7841f743d6b5594a8a41461d322250ba65b0bf1",
    "etc/init.d/S46c43_ssh": "a71912ad6cf0d1f05e28ddcec11942f29bb662ceaa6087ff91125fa3666a2cd1",
    "usr/libexec/dcentos/c43-fabric-identity.sh": "0d7459de3ef298b32f4f87c4fac4e47418f8542158f5d63e4078d1e758ab1c8b",
    "etc/init.d/S50dropbear": "a216df4737ca71405ad87ff61de9082a9f89b1b8a7d9d43126ca0f8462fb5d49",
    "usr/sbin/dcent-enable-ssh": "ef851aaa061de0c8bc6d04e97170924da05bfdcc3f98859772d5d52179fc3074",
    "usr/libexec/dcentos/dcentrald-deploy-recovery.sh": "cb09a1cbd12a35e538d957ff7f54f9691dcb07b391323655c856fb63d2e82fe9",
    "usr/libexec/dcentos/dcentrald-deploy-upgrade-guard.sh": "40a8c722cd1b19af84d8f3280d6ceb3f850707e723aa032cba80f469f9c5437b",
    "usr/libexec/dcentos/dcentrald-fan-custody.sh": "7dc6f023878d70a2dfec11cc71913fbf410311b19ddec66441f96337c9b93912",
    "usr/libexec/dcentos/dcentrald-hw-unresolved-env.sh": "0b6de366f77ba0e7f755aeacfb159d1c459a36a0f0c868a77063826788a9d7b9",
    "usr/libexec/dcentos/dcentrald-process-identity.sh": "b35e5fc8f45dd88feeaef48497168e39a1efc7ca1e8bdff9d9173dc0bbe0789b",
    "usr/libexec/dcentos/dcentrald-session-latch.sh": "a8e96f1409aaafe76061a00989917473853e9f2648bbe257f427e2cfa5dba39d",
    "etc/init.d/S82dcentrald": "234fff313873aece26569d6a6d0efdf995607038154183042ee66ac3caa9a509"
}
# Source-only profile from the independently reviewed C43 boot-parking owner.
# Selecting these fixed hook bytes cannot admit an unreviewed full root/runtime.
SOURCE_HOOKS_CHECKPOINT18 = {
    **SOURCE_HOOKS,
    "etc/init.d/S12fpga_identity": "1cc94b57ba8ffa59ae09dba936ae907a256f78f9c3e5ff76da8047c2499ca467",
    "etc/init.d/S82dcentrald": "16a36a8974d0701e68dba8b94ec45512dbf77c5d6b2ae4f26b9a94c58d8f9c44",
    "usr/libexec/dcentos/c43-sd-ready.sh": "281dd58ecbee67ec47993e582252d7e2fd58938172da3e35438d9d6b4443d310",
}

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def boot_fat_serial(raw: bytes) -> str:
    """Return the boot FAT32 VBR serial as 0x-prefixed hex (SD-ADV-L2).

    The serial is surfaced, not byte-pinned: measured held evidence carries
    build-time-derived serials that DIFFER across checkpoints for the same
    target (am1-s9se 0xb0ee4a39 checkpoint15 vs 0x8cbd06ce checkpoint18;
    am1-s9k 0xb117ee77 vs 0x8ce653ce), so a per-target pin would invalidate
    held media. New compositions pin it deterministically at mkfs time
    (build_sd_c43.sh derives -i from the target's pinned data UUID) and any
    manifest-claimed serial is bound to the inspected bytes.
    """
    if len(raw) < 512:
        raise ValueError("C43 boot FAT volume boot sector required")
    return f"0x{struct.unpack_from('<I', raw, 67)[0]:08x}"


def fat32_files(raw: bytes, *, allow_operator_key=False) -> dict[str, bytes]:
    """Read the producer's flat FAT32 root, including checked long-name links."""
    if len(raw) != 67108864 or raw[510:512] != b"\x55\xaa":
        raise ValueError("exact C43 FAT32 partition required")
    bps, spc, reserved, fats = struct.unpack_from("<HBHB", raw, 11)
    roots, short_sectors, small_fat = struct.unpack_from("<HHxH", raw, 17)
    sectors, fat_sectors = struct.unpack_from("<II", raw, 32)
    root_cluster = struct.unpack_from("<I", raw, 44)[0]
    flags, version = struct.unpack_from("<HH", raw, 40)
    if (bps != 512 or spc not in (1, 2, 4, 8) or reserved < 2 or fats != 2 or roots or short_sectors or small_fat or
            sectors*512 != len(raw) or not fat_sectors or flags or version or raw[71:82].rstrip() != b"DCENT_C43"):
        raise ValueError("C43 FAT32 geometry/label differs")
    # SD-ADV-L4 (accepted divergence): every held vendor S9-family card is
    # FAT16; this rail is FAT32, witnessed on the am1-s9 proven port only —
    # the first C43 (XC7Z007S) cold boot is the first FAT32 witness on this
    # silicon (physical_qualification stays pending for exactly that).
    if boot_fat_serial(raw) == "0x00000000":
        raise ValueError("C43 boot FAT volume carries no VBR serial")
    data_sector = reserved+fats*fat_sectors
    cluster_size = bps*spc
    clusters = (sectors-data_sector)//spc
    if not 65525 <= clusters < 0x0ffffff5 or fat_sectors*bps < (clusters+2)*4:
        raise ValueError("FAT32 allocation geometry is invalid")
    fat = raw[reserved*bps:(reserved+fat_sectors)*bps]
    if fat != raw[(reserved+fat_sectors)*bps:data_sector*bps]:
        raise ValueError("FAT32 copies disagree")

    def chain(first):
        values, seen = [], set()
        while 2 <= first < 0x0ffffff8:
            if first > clusters+1 or first in seen:
                raise ValueError("FAT32 chain loops or leaves the partition")
            seen.add(first); values.append(first)
            first = struct.unpack_from("<I", fat, first*4)[0] & 0x0fffffff
        if first < 0x0ffffff8:
            raise ValueError("FAT32 chain terminator differs")
        return values

    def content(values):
        return b"".join(raw[data_sector*bps+(value-2)*cluster_size:data_sector*bps+(value-1)*cluster_size] for value in values)

    root_chain = chain(root_cluster)
    if len(root_chain)*cluster_size > 65536:
        raise ValueError("bounded FAT root directory required")
    directory = content(root_chain)
    owned, files, long_names, remaining, checksum = set(root_chain), {}, {}, 0, None
    for offset in range(0, len(directory), 32):
        entry = directory[offset:offset+32]
        if entry[0] == 0:
            if remaining:
                raise ValueError("unfinished FAT long name")
            break
        if entry[0] == 0xe5:
            long_names, remaining, checksum = {}, 0, None
            continue
        if entry[11] == 0x0f:
            number = entry[0] & 0x1f
            if entry[0] & 0x40:
                if remaining or not 1 <= number <= 20:
                    raise ValueError("invalid FAT long-name sequence")
                remaining, checksum = number, entry[13]
            if number != remaining or entry[13] != checksum or entry[12] or entry[26:28] != bytes(2):
                raise ValueError("FAT long-name ordinal/checksum differs")
            long_names[number] = entry[1:11]+entry[14:26]+entry[28:32]
            remaining -= 1
            continue
        if entry[11] & 0x08:
            if long_names:
                raise ValueError("long-name volume alias refused")
            continue
        if entry[11] & 0x10 or remaining:
            raise ValueError("flat completed FAT boot directory required")
        if long_names:
            actual = 0
            for value in entry[:11]:
                actual = (((actual & 1) << 7)+(actual >> 1)+value) & 255
            if actual != checksum:
                raise ValueError("FAT short/long name checksum differs")
            name = b"".join(long_names[number] for number in sorted(long_names)).decode("utf-16le").split("\0", 1)[0].rstrip("\uffff")
        else:
            base, extension = entry[:8].decode("ascii").rstrip(), entry[8:11].decode("ascii").rstrip()
            if entry[12] & 8: base = base.lower()
            if entry[12] & 16: extension = extension.lower()
            name = base+("."+extension if extension else "")
        long_names, checksum = {}, None
        if name in files or name not in (*BOOT_NAMES, *((OPERATOR_PUBLIC_KEY,) if allow_operator_key else ())):
            raise ValueError("duplicate or unknown FAT boot file")
        first = (struct.unpack_from("<H", entry, 20)[0] << 16) | struct.unpack_from("<H", entry, 26)[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        values = chain(first)
        if not 0 < size <= 8*1024*1024 or len(values) != (size+cluster_size-1)//cluster_size or owned.intersection(values):
            raise ValueError("FAT file bounds or cluster ownership differs")
        owned.update(values)
        files[name] = content(values)[:size]
    if set(files) - ({OPERATOR_PUBLIC_KEY} if allow_operator_key else set()) != set(BOOT_NAMES):
        raise ValueError("complete exact C43 boot files required")
    if OPERATOR_PUBLIC_KEY in files: operator_public_key(files[OPERATOR_PUBLIC_KEY])
    return files

def operator_public_key(raw: bytes) -> int:
    """Allow only the bounded public-key provisioning file read by S46."""
    if not 0 < len(raw) <= 8192: raise ValueError("bounded Ed25519 public-key file required")
    count = 0
    for line in raw.decode("ascii").splitlines():
        fields = line.split()
        if not fields or fields[0].startswith("#"): continue
        if len(fields) < 2 or fields[0] != "ssh-ed25519" or len(fields[1]) != 68:
            raise ValueError("only Ed25519 public keys may provision C43 SSH")
        try: value = base64.b64decode(fields[1], validate=True)
        except ValueError as error: raise ValueError("invalid Ed25519 public-key encoding") from error
        if len(value) != 51 or value[:19] != b"\0\0\0\x0bssh-ed25519\0\0\0\x20":
            raise ValueError("invalid Ed25519 public-key structure")
        count += 1
    if not 1 <= count <= 16: raise ValueError("one to sixteen Ed25519 public keys required")
    return count

class ExtFiles:
    """Read protected paths in the exact one-group 4KiB C43 filesystems."""
    def __init__(self, raw: bytes, *, data: bool = False):
        if not isinstance(raw, bytes): raise ValueError("immutable filesystem bytes required")
        expected_size = 67108864 if data else 134217728
        features = (0x3c, 0x242, 0x73) if data else (0x38, 2, 3)
        if len(raw) != expected_size or struct.unpack_from("<H", raw, 1080)[0] != 0xef53:
            raise ValueError("exact C43 root/data filesystem required")
        self.raw, self.blocks, self.inodes = raw, struct.unpack_from("<I", raw, 1028)[0], struct.unpack_from("<I", raw, 1024)[0]
        self.inode_size = struct.unpack_from("<H", raw, 1112)[0]
        if (struct.unpack_from("<I", raw, 1048)[0] != 2 or self.blocks*4096 != len(raw) or
                struct.unpack_from("<III", raw, 1116) != features or struct.unpack_from("<H", raw, 1082)[0] != 1 or
                not 128 <= self.inode_size <= 512 or self.inode_size & (self.inode_size-1)):
            raise ValueError("C43 filesystem geometry/features/state differs")
        if struct.unpack_from("<I", raw, 1056)[0] < self.blocks or struct.unpack_from("<I", raw, 1064)[0] != self.inodes:
            raise ValueError("one exact C43 block/inode group required")
        self.block_bitmap, self.inode_bitmap, self.table = struct.unpack_from("<III", raw, 4096)
        if not all(1 <= value < self.blocks for value in (self.block_bitmap, self.inode_bitmap, self.table)):
            raise ValueError("filesystem metadata leaves partition")
        self.uuid = str(uuid.UUID(bytes=raw[1128:1144]))
        expected_label = b"DCENT_C43_DATA" if data else b"DCENT_C43_ROOT"
        if raw[1144:1160].rstrip(b"\0") != expected_label or self.uuid == str(uuid.UUID(int=0)):
            raise ValueError("C43 filesystem label/UUID differs")
        if not data:
            analyze_ext2_image(raw)

    def block(self, number):
        if not 1 <= number < self.blocks or not (self.raw[self.block_bitmap*4096+number//8] & (1 << (number % 8))):
            raise ValueError("file references an unallocated or invalid block")
        return self.raw[number*4096:(number+1)*4096]

    def inode(self, number):
        if not 1 <= number <= self.inodes or not (self.raw[self.inode_bitmap*4096+(number-1)//8] & (1 << ((number-1) % 8))):
            raise ValueError("path references an unallocated inode")
        offset = self.table*4096+(number-1)*self.inode_size
        value = self.raw[offset:offset+self.inode_size]
        if len(value) != self.inode_size:
            raise ValueError("truncated inode table")
        return value

    def contents(self, number, *, maximum=32*1024*1024, directory=False, expected_links=1):
        inode = self.inode(number)
        mode, uid = struct.unpack_from("<HH", inode)
        size = struct.unpack_from("<I", inode, 4)[0]
        gid, links = struct.unpack_from("<HH", inode, 24)
        if ((mode & 0xf000) != (0x4000 if directory else 0x8000) or uid or gid or any(inode[120:124]) or mode & 0o022 or
                (not directory and links != expected_links) or not 0 <= size <= maximum or
                (not directory and struct.unpack_from("<I", inode, 108)[0])):
            raise ValueError("protected bounded root file/directory required")
        needed, seen, blocks = (size+4095)//4096, set(), []
        flags = struct.unpack_from("<I", inode, 32)[0]
        def add(block):
            if block in seen:
                raise ValueError("inode block alias or cycle")
            seen.add(block); self.block(block); blocks.append(block)
        if flags & 0x80000:
            magic, entries, maximum_entries, depth = struct.unpack_from("<HHHH", inode, 40)
            if magic != 0xf30a or depth or not 0 <= entries <= maximum_entries <= 4:
                raise ValueError("bounded inline data-directory extent required")
            logical = 0
            for index in range(entries):
                at, length, high, low = struct.unpack_from("<IHHI", inode, 52+index*12)
                if at != logical or high or not 0 < length < 32768:
                    raise ValueError("sparse, unwritten or wide extent refused")
                for block in range(low, low+length): add(block)
                logical += length
        else:
            pointers = struct.unpack_from("<15I", inode, 40)
            def indirect(block, depth):
                if len(blocks) >= needed: return
                if block in seen: raise ValueError("inode indirect block cycle")
                seen.add(block)
                values = struct.unpack("<1024I", self.block(block))
                for value in values:
                    if len(blocks) >= needed: break
                    if depth == 1: add(value)
                    else: indirect(value, depth-1)
            for value in pointers[:12]:
                if len(blocks) >= needed: break
                add(value)
            for depth, value in enumerate(pointers[12:], 1):
                if len(blocks) >= needed: break
                indirect(value, depth)
        if len(blocks) != needed:
            raise ValueError("inode data allocation differs from size")
        return b"".join(self.block(block) for block in blocks)[:size]

    def entries(self, number):
        raw, result, at = self.contents(number, maximum=65536, directory=True), {}, 0
        while at < len(raw):
            if at+8 > len(raw): raise ValueError("truncated directory")
            inode, length, name_length, _kind = struct.unpack_from("<IHBB", raw, at)
            if length < 8 or length % 4 or at+length > len(raw) or at % 4096+length > 4096 or name_length > length-8:
                raise ValueError("directory record bounds differ")
            if inode:
                name = raw[at+8:at+8+name_length].decode("utf-8")
                if not name or "/" in name or "\0" in name or name in result: raise ValueError("duplicate/invalid directory name")
                result[name] = inode
            at += length
        return result

    def find(self, path):
        current = 2
        for name in path.strip("/").split("/"):
            if name in ("", ".", ".."): raise ValueError("canonical filesystem path required")
            current = self.entries(current).get(name)
            if current is None: return None
        return current

    def read(self, path, maximum=32*1024*1024, *, expected_links=1):
        number = self.find(path)
        if number is None: raise ValueError("required C43 root file absent: "+path)
        return self.contents(number, maximum=maximum, expected_links=expected_links)

def boot_identity(files, target):
    """Bind actual C43 BOOT/FPGA plus the watchdog-only donor DTB edit."""
    for name, (size, digest) in SOURCE_PINS.items():
        if len(files[name]) != size or sha(files[name]) != digest:
            raise ValueError("exact independently pinned C43 boot input differs: " + name)
    boot = files["BOOT.BIN"]
    pointer = struct.unpack_from("<I", boot, 0x9c)[0]
    header = struct.unpack_from("<16I", boot, pointer + 64)
    if (sum(header) & 0xffffffff != 0xffffffff or header[5] * 4 != 0x1d740 or
            header[0] * 4 != 2083744 or boot[0x1d740:0x1d740 + 2083744] != files["c43-system.bin"]):
        raise ValueError("C43 resident XC7Z007S FPGA partition differs")
    fit = parse_fdt(files["c43-fabric.itb"], limits=FdtLimits(max_total_bytes=4*1024*1024, max_property_bytes=3*1024*1024))
    required = {"data": files["c43-system.bin"], "type": b"firmware\0", "arch": b"arm\0", "compression": b"none\0"}
    for name, value in required.items():
        if fit.require_property("/images/c43-raw", name) != value:
            raise ValueError("C43 FIT raw payload/format differs: " + name)
    if (fit.require_property("/images/c43-raw/hash-1", "algo") != b"sha256\0" or
            fit.require_property("/images/c43-raw/hash-1", "value") != bytes.fromhex(BITSTREAM_SHA256)):
        raise ValueError("C43 FIT independently pinned FPGA hash differs")
    if sha(files["uEnv.txt"]) != ENV_PINS[target]:
        raise ValueError("exact C43 SD boot commands differ")
    dt = parse_fdt(files["devicetree.dtb"])
    properties = {node.path + ":" + prop.name: prop.value for node in dt.nodes for prop in node.properties}
    def cells(*values): return struct.pack(">" + "I" * len(values), *values)
    watchdog = "/amba@0/watchdog@f8005000:"
    additions = {watchdog + "compatible": b"cdns,wdt-r1p2\0", watchdog + "clocks": cells(2, 45),
                 watchdog + "interrupt-parent": cells(3), watchdog + "interrupts": cells(0, 9, 1),
                 watchdog + "reg": cells(0xf8005000, 0x1000), watchdog + "timeout-sec": cells(60),
                 watchdog + "reset-on-timeout": b""}
    for name, value in additions.items():
        if properties.pop(name, None) != value:
            raise ValueError("exact C43 PS watchdog property differs: " + name)
    old_nodes = {node.path for node in dt.nodes} - {"/amba@0/watchdog@f8005000"}
    if sha(json.dumps(sorted(old_nodes), separators=(",", ":")).encode()) != STOCK_NODE_PATHS_SHA256:
        raise ValueError("unrelated C43 source DT nodes differ")
    encoded = json.dumps({name: value.hex() for name, value in properties.items()}, sort_keys=True, separators=(",", ":")).encode()
    if sha(encoded) != STOCK_PROPERTIES_SHA256 or dt.reservations:
        raise ValueError("unrelated C43 source DT properties/reservations differ")


def arm_executable(raw):
    if len(raw) < 84 or raw[:7] != b"\x7fELF\x01\x01\x01":
        raise ValueError("complete ARM executable required")
    _ident, kind, machine, version, entry, phoff, _sections, flags, hsize, psize, count, *_ = struct.unpack_from("<16sHHIIIIIHHHHHH", raw)
    if (kind not in (2, 3) or machine != 40 or version != 1 or flags >> 24 != 5 or
            hsize != 52 or psize != 32 or not 1 <= count <= 64 or phoff < 52 or phoff+count*32 > len(raw)):
        raise ValueError("ARM runtime header/program table differs")
    executable = False
    for index in range(count):
        ptype, offset, address, _physical, size, memory, mode, _align = struct.unpack_from("<8I", raw, phoff+index*32)
        if ptype == 1:
            if size > memory or offset+size > len(raw): raise ValueError("ARM load segment is truncated")
            executable |= bool(mode & 1 and address <= (entry & ~1) < address+memory)
    if not executable: raise ValueError("ARM runtime entry has no executable segment")

def root_identity(root_bytes, data_bytes, target, *, current_snapshot=False):
    root, data = ExtFiles(root_bytes), ExtFiles(data_bytes, data=True)
    data_directory = data.entries(2)
    data_names = set(data_directory)
    if data.uuid != DATA_UUIDS[target]:
        raise ValueError("exact stable C43 data UUID required; retain old random-UUID snapshots and use fresh recovery with separately reviewed configuration transfer")
    if root.uuid == data.uuid or (not current_snapshot and data_names != {".", "..", "lost+found"}):
        raise ValueError("fresh separate C43 data filesystem required")
    if data_directory.get(".") != 2 or data_directory.get("..") != 2:
        raise ValueError("data filesystem root directory identity differs")
    if not current_snapshot and set(data.entries(data_directory["lost+found"])) != {".", ".."}:
        raise ValueError("fresh empty C43 lost+found required")
    identities = {"board_target": target, "board_family": "am1", "platform": "zynq-c43",
                  "c43-bitstream.sha256": BITSTREAM_SHA256, "c43-root-uuid": root.uuid,
                  "c43-data-uuid": data.uuid, "release-image": "release_image=1"}
    for name, value in identities.items():
        if root.read("etc/dcentos/"+name, 256) != (value+"\n").encode():
            raise ValueError("C43 root identity/UUID differs: "+name)
    if not SOURCE_HOOKS:
        raise ValueError("reviewed C43 startup source pins unavailable")
    s12_digest = sha(root.read("etc/init.d/S12fpga_identity", 128*1024))
    profiles = (("checkpoint15", SOURCE_HOOKS, REVIEWED_RUNTIME_PINS),
                ("checkpoint18", SOURCE_HOOKS_CHECKPOINT18, REVIEWED_RUNTIME_PINS_CHECKPOINT18))
    matched = [(name, hooks, runtime) for name, hooks, runtime in profiles
               if hooks.get("etc/init.d/S12fpga_identity") == s12_digest]
    if len(matched) != 1:
        raise ValueError("C43 startup source differs: etc/init.d/S12fpga_identity")
    startup_profile, hooks, expected_runtime = matched[0]
    for name, digest in hooks.items():
        if sha(root.read(name, 128*1024)) != digest:
            raise ValueError("C43 startup source differs: "+name)
    for name, digest in zip(("etc/dcentrald.toml", "etc/dcentrald-experimental.toml"), CONFIG_PINS[target]):
        if sha(root.read(name, 16384)) != digest:
            raise ValueError("target-specific idle-first C43 root config differs")
    forbidden = ("data/dcentrald.toml", "data/dcentrald", "data/dcentrald-experimental.toml", "etc/dcentos/external-media-ephemeral-root",
                 "etc/dcentos/xil25-seed", "etc/default/dcentrald-am2-xil-env", "etc/dcentrald/xil_override.toml",
                 "etc/dcentos/rail_gpio", "etc/dcentos/psu_config", "etc/dcentos/partial_yield_floor",
                 "usr/libexec/dcentos/am2-fabric-identity.sh", "usr/libexec/dcentos/am2-native-ota.sh")
    forbidden += tuple("etc/init.d/"+name for name in ("S10udevd", "S10modules", "S11modules", "S15pic_boot", "S37board_setup",
                                                     "S37bitmainer_setup", "S50telnet", "S81dcentos-xil25-seed", "S99upgrade", "S99verify"))
    for name in forbidden:
        if root.find(name) is not None:
            raise ValueError("foreign or NAND/persistent override in C43 image: "+name)
    recorded = json.loads(root.read("etc/dcentos/c43-runtime-inputs.json", 16384), object_pairs_hook=_unique)
    if set(recorded) != {"dcentrald", "dcentos-init", "dcentos-discovery"}:
        raise ValueError("complete C43 runtime inventory required")
    daemon = root.find("usr/bin/dcentrald")
    if daemon is None or root.find("usr/local/bin/dcentrald") != daemon:
        raise ValueError("C43 canonical daemon paths must share one inode with exactly two links")
    # The boot helper and supervisor deliberately use the same reviewed bytes.
    # This is the sole protected file allowed to have more than one link.
    if struct.unpack_from("<H", root.inode(daemon), 26)[0] != 2:
        raise ValueError("C43 canonical daemon paths must share one inode with exactly two links")
    observed = {}
    for name in recorded:
        raw = root.read("sbin/init" if name == "dcentos-init" else "usr/bin/"+name,
                        expected_links=2 if name == "dcentrald" else 1)
        arm_executable(raw)
        observed[name] = {"bytes": len(raw), "sha256": sha(raw)}
        if observed[name] != recorded[name]: raise ValueError("embedded runtime inventory differs: "+name)
        if name != "dcentos-discovery" and root.read("etc/dcentos/"+name+".sha256", 65) != (sha(raw)+"\n").encode():
            raise ValueError("runtime startup hash marker differs: "+name)
    reviewed = bool(expected_runtime) and observed == expected_runtime
    root_record = {"bytes": len(root_bytes), "sha256": sha(root_bytes), "runtime": observed}
    root_reviewed = root_record in REVIEWED_ROOT_PINS.get(target, ())
    return {"root_uuid": root.uuid, "data_uuid": data.uuid, "runtime": observed,
            "startup_profile": startup_profile,
            "current_native_runtime_reviewed": reviewed, "complete_root_artifact_reviewed": root_reviewed}

def validate_native_c43_image(path: Path, target: str, *, current_snapshot=False) -> dict:
    if target not in TARGETS:
        raise ValueError("exact am1-s9se or am1-s9k target required")
    def artifacts(manifest):
        required = {*BOOT_NAMES, "rootfs.ext2", "data.ext4"}
        actual = manifest.get("artifacts")
        if not isinstance(actual, dict) or not required <= set(actual) <= required | {"boot.vfat"}:
            raise ValueError("complete C43 image artifacts required; boot components alone are insufficient")
        for name, record in actual.items():
            if (not isinstance(record, dict) or set(record) != {"bytes", "sha256"} or type(record["bytes"]) is not int or
                    record["bytes"] <= 0 or not isinstance(record["sha256"], str) or len(record["sha256"]) != 64 or
                    any(char not in "0123456789abcdef" for char in record["sha256"])):
                raise ValueError("invalid C43 artifact record: "+name)
    path = Path(path).absolute()
    if path.is_dir(): path = path/"dcentos-sd.img"
    if path != path.resolve(): raise ValueError("direct canonical image path required")
    before = _regular(path, IMAGE_BYTES)
    if before.st_size != IMAGE_BYTES: raise ValueError("exact C43 three-partition image size required")
    manifest_path = Path(str(path)+".manifest.json")
    manifest_before = _regular(manifest_path, 1024**2)
    with _open_regular(manifest_path, manifest_before) as stream:
        manifest_raw = stream.read(1024**2+1)
    manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
    required = {"schema": SCHEMA, "target": target+"-sd-standalone", "board_target": target,
                "install_scope": "external_media_boot", "requires_sd_present": True,
                "nand_writes": False, "physical_qualification": "pending", "boot_artifacts_complete": True,
                "image": path.name, "image_size_bytes": IMAGE_BYTES}
    if not isinstance(manifest, dict): raise ValueError("C43 manifest object required")
    for name, value in required.items():
        if type(manifest.get(name)) is not type(value) or manifest[name] != value:
            raise ValueError("C43 manifest does not match selected route: "+name)
    if manifest.get("allow_incomplete") is True: raise ValueError("complete C43 image required")
    artifacts(manifest)
    if (manifest["artifacts"]["data.ext4"]["bytes"] != 67108864 or not isinstance(manifest.get("image_sha256"), str) or
            len(manifest["image_sha256"]) != 64 or any(char not in "0123456789abcdef" for char in manifest["image_sha256"])):
        raise ValueError("bounded data partition and image digest required")
    expected = [{"index": index+1, "start_sector": start, "sectors": count, "type": kind}
                for index, (start, count, kind) in enumerate(PARTITIONS)]
    if manifest.get("partitions") != expected: raise ValueError("C43 partition manifest differs")
    with _open_regular(path, before) as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(IMAGE_BYTES+1)
        after = os.fstat(stream.fileno())
    if (len(raw) != IMAGE_BYTES or not os.path.samestat(after, path.lstat()) or
            any(getattr(opened, field) != getattr(after, field) for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"))):
        raise ValueError("image changed during independent inspection")
    with _open_regular(manifest_path, manifest_before) as stream:
        if stream.read(1024**2+1) != manifest_raw: raise ValueError("manifest changed during inspection")
    image_digest = sha(raw)
    if not current_snapshot and image_digest != manifest.get("image_sha256"):
        raise ValueError("C43 image SHA256 differs from manifest")
    validated = {"image_path": str(path), "manifest_path": str(manifest_path), "board_target": target,
                 "image_sha256": image_digest, "image_bytes": len(raw), "manifest_sha256": sha(manifest_raw),
                 "proof_scope": "independent_boot_root_and_observed_data" if current_snapshot else "local_image_manifest_integrity",
                 "release_authentication_verified": False, "current_snapshot": current_snapshot}
    mbr = bytearray(512)
    for index, (start, count, kind) in enumerate(PARTITIONS):
        struct.pack_into("<B3sB3sII", mbr, 446+index*16, 0x80 if index == 0 else 0,
                         b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)
    mbr[510:] = b"\x55\xaa"
    if raw[:512] != mbr or any(raw[512:2048*512]): raise ValueError("exact C43 MBR/gap differs")
    parts = [raw[start*512:(start+count)*512] for start, count, _kind in PARTITIONS]
    files = fat32_files(parts[0], allow_operator_key=current_snapshot)
    for name, data in {**files, "rootfs.ext2": parts[1], "data.ext4": parts[2]}.items():
        if current_snapshot and name in ("data.ext4", OPERATOR_PUBLIC_KEY): continue
        if manifest["artifacts"][name] != {"bytes": len(data), "sha256": sha(data)}:
            raise ValueError("embedded partition/file differs from manifest: "+name)
    if not current_snapshot and "boot.vfat" in manifest["artifacts"] and manifest["artifacts"]["boot.vfat"] != {"bytes": len(parts[0]), "sha256": sha(parts[0])}:
        raise ValueError("boot partition differs from manifest")
    boot_identity(files, target)
    identity = root_identity(parts[1], parts[2], target, current_snapshot=current_snapshot)
    # SD-ADV-L1: the BM1391 twin's manifest-UUID law. Historical checkpoint
    # manifests predate the fields, so an ABSENT claim stays admissible, but
    # any UUID a manifest DOES claim must equal independent inspection.
    # assemble() records both on every new composition.
    if any(manifest.get(name) is not None and manifest[name] != identity[name]
           for name in ("root_uuid", "data_uuid")):
        raise ValueError("manifest filesystem UUID differs from independent inspection")
    # SD-ADV-L2: same claim-check law for the boot FAT VBR serial.
    observed_serial = boot_fat_serial(parts[0])
    if manifest.get("boot_fat_serial") is not None and manifest["boot_fat_serial"] != observed_serial:
        raise ValueError("manifest boot FAT serial differs from independent inspection")
    qualified = (identity["current_native_runtime_reviewed"] or current_snapshot) and identity["complete_root_artifact_reviewed"]
    return {**validated, **identity,
            "state": "current_native_sd_candidate_verified" if qualified else "structural_candidate_runtime_or_root_review_pending",
            "partition_sha256": [sha(part) for part in parts], "independent_boot_and_root_verified": True,
            "qualified_full_candidate": qualified, "physical_qualification": "pending",
            "nand_writes": False, "device_contact": "none", "network_contact": "none",
            "operator_public_key_file_present": OPERATOR_PUBLIC_KEY in files,
            "boot_fat_serial": observed_serial,
            "stock_ramdisk_fallback": STOCK_RAMDISK_FALLBACK,
            "lifecycle": "SD must remain inserted; power off and remove it to return to original NAND firmware"}

def prepare_c43_media(path: Path, target: str, *, output: Path | None = None,
                          operation: str = "prepare", current_image: Path | None = None) -> dict:
    if operation not in ("prepare", "update", "recovery"): raise ValueError("prepare, update or recovery required")
    if operation == "update" and current_image is None: raise ValueError("SD update requires the exact current image and manifest")
    if operation != "update" and current_image is not None: raise ValueError("current image is only valid for SD update")
    current = validate_native_c43_image(current_image, target, current_snapshot=True) if current_image is not None else None
    candidate = validate_native_c43_image(path, target)
    if current is not None and current["data_uuid"] != candidate["data_uuid"]:
        raise ValueError("SD update requires the exact stable data UUID; implicit data migration refused")
    result = {**candidate, "operation": operation, "current_image": current,
              "current_image_preserved": current is not None, "output_directory": None,
              "update_scope": "new image with exact prior data partition" if current else "fresh SD image with empty data partition"}
    if output is None: return result
    if not candidate["qualified_full_candidate"] or (current is not None and not current["qualified_full_candidate"]):
        raise ValueError("reviewed current native ARM runtime and complete root artifact are required before preparation")
    output = Path(output).absolute()
    if output.exists() or output.is_symlink() or output.parent.resolve() != output.parent:
        raise ValueError("new direct output directory required; existing images are preserved")
    output.mkdir(mode=0o700)
    source = Path(candidate["image_path"])
    destination = output/source.name
    with _open_regular(source, _regular(source, IMAGE_BYTES)) as incoming, destination.open("xb") as outgoing:
        destination.chmod(0o600)
        digest = hashlib.sha256()
        for position in range(0, IMAGE_BYTES, 1024*1024):
            chunk = incoming.read(min(1024*1024, IMAGE_BYTES-position))
            if len(chunk) != min(1024*1024, IMAGE_BYTES-position): raise ValueError("candidate shortened during preparation")
            outgoing.write(chunk); digest.update(chunk)
        if incoming.read(1): raise ValueError("candidate grew during preparation")
        outgoing.flush(); os.fsync(outgoing.fileno())
    if digest.hexdigest() != candidate["image_sha256"]: raise ValueError("candidate changed during retained-file preparation")
    source_manifest = Path(candidate["manifest_path"])
    with _open_regular(source_manifest, _regular(source_manifest, 1024**2)) as handle:
        manifest_raw = handle.read(1024**2+1)
    if sha(manifest_raw) != candidate["manifest_sha256"]: raise ValueError("candidate manifest changed during preparation")
    if current is not None:
        prior = Path(current["image_path"])
        with _open_regular(prior, _regular(prior, IMAGE_BYTES)) as incoming, destination.open("r+b") as outgoing:
            full_digest, data_digest = hashlib.sha256(), hashlib.sha256()
            start = PARTITIONS[2][0]*512
            outgoing.seek(start)
            position = 0
            while position < IMAGE_BYTES:
                chunk = incoming.read(min(1024*1024, IMAGE_BYTES-position))
                if not chunk: raise ValueError("current snapshot shortened during preparation")
                full_digest.update(chunk)
                if position+len(chunk) > start:
                    user_bytes = chunk[max(0, start-position):]
                    outgoing.write(user_bytes); data_digest.update(user_bytes)
                position += len(chunk)
            if incoming.read(1): raise ValueError("current snapshot grew during preparation")
            outgoing.flush(); os.fsync(outgoing.fileno())
        if (full_digest.hexdigest() != current["image_sha256"] or position != IMAGE_BYTES or
                data_digest.hexdigest() != current["partition_sha256"][2]):
            raise ValueError("current SD snapshot changed while preserving its data")
        manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
        manifest["artifacts"]["data.ext4"] = {"bytes": 67108864, "sha256": data_digest.hexdigest()}
        with destination.open("rb") as stream:
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024*1024), b""): digest.update(chunk)
        manifest["image_sha256"] = digest.hexdigest()
        manifest["sd_update"] = {"template_manifest_sha256": candidate["manifest_sha256"],
                                 "current_snapshot_sha256": current["image_sha256"], "data_preserved_byte_exact": True}
        manifest_raw = (json.dumps(manifest, indent=2)+"\n").encode()
    with (output/(source.name+".manifest.json")).open("xb") as handle:
        handle.write(manifest_raw); handle.flush(); os.fsync(handle.fileno())
    checked = validate_native_c43_image(destination, target, current_snapshot=current is not None)
    if (checked["manifest_sha256"] != sha(manifest_raw) or checked["image_sha256"] != digest.hexdigest() or
            checked["partition_sha256"][:2] != candidate["partition_sha256"][:2] or
            checked["partition_sha256"][2] != (current or candidate)["partition_sha256"][2]):
        raise ValueError("prepared image readback differs")
    result.update(state="new_sd_update_prepared" if current else "new_sd_candidate_prepared", output_directory=str(output),
                  output_image=str(destination), output_image_sha256=checked["image_sha256"], data_preserved_byte_exact=current is not None)
    with (output/"toolbox-preparation.json").open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(result, indent=2)+"\n"); handle.flush(); os.fsync(handle.fileno())
    if os.name == "posix":
        descriptor = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(descriptor)
        finally: os.close(descriptor)
    return result
