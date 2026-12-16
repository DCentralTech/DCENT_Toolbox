# SPDX-License-Identifier: GPL-3.0-only
"""Exact S15/T15 native SD candidate consumer; no NAND or block-device access."""
from __future__ import annotations

import hashlib
import base64
import json
import os
from pathlib import Path
import struct
import uuid

from dcent_toolbox.core.ext2_image import analyze_ext2_image
from dcent_toolbox.core.flattened_device_tree import FdtLimits, parse_fdt
from dcent_toolbox.core.native_sd_image import _open_regular, _regular, _unique

SCHEMA = "dcentos.bm1391_sd_image_manifest.v1"
TARGETS = ("am1-s15", "am1-t15")
DATA_UUIDS = {"am1-s15": "e7f1ccaa-a248-5347-8edb-16de3e90e011", "am1-t15": "88ab29c7-9c3d-5638-8cdb-af74c58fa232"}
IMAGE_BYTES = 526336*512
PARTITIONS = ((2048, 131072, 0x0c), (133120, 262144, 0x83), (395264, 131072, 0x83))
BOOT_NAMES = ("BOOT.BIN", "uImage", "devicetree.dtb", "bm1391-system.bin", "bm1391-fabric.itb", "uEnv.txt")
OPERATOR_PUBLIC_KEY = "DCENT_SSH_KEY.pub"
BITSTREAM_SHA256 = "75e0b98b73822da3e195bb8ebd9235dfa3fb98c658838fe01c7accbe6a581dcd"
SOURCE_PINS = {"BOOT.BIN": (2735664, "e6b85d66e226856203588794afb56da458716129852848c2c6069cb0ba84ab32"),
               "uImage": (4006832, "85f7da5f8205a684acb057ce7268d2e395bc4f39e5ae4c088bbf4ede1fcb638f"),
               "bm1391-system.bin": (2083744, BITSTREAM_SHA256)}
STOCK_PROPERTIES_SHA256 = "2588af90719d6226661823af40877f9f2889e29bcd77f6343a23438de55b97f4"
STOCK_NODE_PATHS_SHA256 = "3a13fbf232759f89eb0b6a7fe5188f2a9aa2098270aff6365fe580288715a2a9"
ENV_PINS = {"am1-s15": "1e9ba54abc77ad07b9a5a1d7c15a8cbf9bba4bc0552df61eaecb987b4c19131d",
            "am1-t15": "920acdac6336dbc46a5f2eb5ad642377f01e94489c1c19de040120751dd37678"}
CONFIG_PINS = {
    "am1-s15": ("e4caf569a759da79eac92f20382bcaf897b69134f06aec230f81d51a9b31fdb6", "08b871953528965886f8f687f029c36b464055e5753bfa2e7d71a1eef11401db"),
    "am1-t15": ("5d2d2223b712b6a38ee92a4ca3f23226bb49f0563da0ac1328d2ff4a7e79f790", "1e27d4f4d428012c6e3829f0def5223fc0ee8b67f754ec796e8913db2237bcf0"),
}
CURRENT_CONFIG_PINS = {
    "am1-s15": "9193d36b5a666e7a1ab5b040225b491d78749ca1938fff06c8ecbce9d493cf2e",
    "am1-t15": "bb536e135b1080296113ca63a1f644699f1f8240d161e7514b8f43b8ae094410",
}
V0110_CONFIG_PINS = {
    "am1-s15": "a72b6292c2a91f5f07f9e5faf637eb1504968a62a95e5b975b0166800c8a95a0",
    "am1-t15": "fe7c30f52679f5f09bb09b8af0ccd456b4cf5e3d5011d570e4609bc96df322ef",
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def boot_fat_serial(raw: bytes) -> str:
    """Return the boot FAT32 VBR serial as 0x-prefixed hex (SD-ADV-L2).

    Surfaced, not byte-pinned: measured held evidence carries build-time
    serials that differ per build for the same target (am1-s15 0x13e954d0
    checkpoint15 vs am1-s9se 0xb0ee4a39 — mkfs.vfat without -i derives the
    serial from the wall clock), so a per-target pin would invalidate held
    media. New compositions pin it deterministically (build_sd_bm1391.sh
    derives -i from the target's pinned data UUID) and any manifest-claimed
    serial is bound to the inspected bytes.
    """
    if len(raw) < 512:
        raise ValueError("BM1391 boot FAT volume boot sector required")
    return f"0x{struct.unpack_from('<I', raw, 67)[0]:08x}"


def fat32_files(raw: bytes, *, allow_operator_key=False) -> dict[str, bytes]:
    """Read the exact historical BM1391 boot layout; its contract is unchanged."""
    return _fat32_files(raw, label=b"DCENT1391", boot_names=BOOT_NAMES,
                        allow_operator_key=allow_operator_key)


def _fat32_files(raw: bytes, *, label: bytes, boot_names: tuple[str, ...],
                 allow_operator_key=False) -> dict[str, bytes]:
    """PS-only filesystem decoder; the caller owns exact family labels/names."""
    if len(raw) != 67108864 or raw[510:512] != b"\x55\xaa":
        raise ValueError("exact BM1391 FAT32 partition required")
    bps, spc, reserved, fats = struct.unpack_from("<HBHB", raw, 11)
    roots, short_sectors, small_fat = struct.unpack_from("<HHxH", raw, 17)
    sectors, fat_sectors = struct.unpack_from("<II", raw, 32)
    root_cluster = struct.unpack_from("<I", raw, 44)[0]
    flags, version = struct.unpack_from("<HH", raw, 40)
    if (bps != 512 or spc not in (1, 2, 4, 8) or reserved < 2 or fats != 2 or roots or short_sectors or small_fat or
            sectors*512 != len(raw) or not fat_sectors or flags or version or raw[71:82].rstrip() != label):
        raise ValueError("BM1391 FAT32 geometry/label differs")
    # SD-ADV-L4 (accepted divergence): held vendor S15/T15-era cards are
    # FAT16; this rail is FAT32, witnessed on the am1-s9 proven port only.
    if boot_fat_serial(raw) == "0x00000000":
        raise ValueError("BM1391 boot FAT volume carries no VBR serial")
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
        if name in files or name not in (*boot_names, *((OPERATOR_PUBLIC_KEY,) if allow_operator_key else ())):
            raise ValueError("duplicate or unknown FAT boot file")
        first = (struct.unpack_from("<H", entry, 20)[0] << 16) | struct.unpack_from("<H", entry, 26)[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        values = chain(first)
        if not 0 < size <= 8*1024*1024 or len(values) != (size+cluster_size-1)//cluster_size or owned.intersection(values):
            raise ValueError("FAT file bounds or cluster ownership differs")
        owned.update(values)
        files[name] = content(values)[:size]
    if set(files) - ({OPERATOR_PUBLIC_KEY} if allow_operator_key else set()) != set(boot_names):
        raise ValueError("complete exact BM1391 boot files required")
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
            raise ValueError("only Ed25519 public keys may provision BM1391 SSH")
        try: value = base64.b64decode(fields[1], validate=True)
        except ValueError as error: raise ValueError("invalid Ed25519 public-key encoding") from error
        if len(value) != 51 or value[:19] != b"\0\0\0\x0bssh-ed25519\0\0\0\x20":
            raise ValueError("invalid Ed25519 public-key structure")
        count += 1
    if not 1 <= count <= 16: raise ValueError("one to sixteen Ed25519 public keys required")
    return count


class _ExtFiles:
    """Read protected paths in the exact one-group 4KiB BM1391 filesystems."""
    def __init__(self, raw: bytes, *, data: bool = False, root_label: bytes, data_label: bytes):
        if not isinstance(raw, bytes): raise ValueError("immutable filesystem bytes required")
        self.data = data
        expected_size = 67108864 if data else 134217728
        features = (0x3c, 0x242, 0x73) if data else (0x38, 2, 3)
        if len(raw) != expected_size or struct.unpack_from("<H", raw, 1080)[0] != 0xef53:
            raise ValueError("exact BM1391 root/data filesystem required")
        self.raw, self.blocks, self.inodes = raw, struct.unpack_from("<I", raw, 1028)[0], struct.unpack_from("<I", raw, 1024)[0]
        self.inode_size = struct.unpack_from("<H", raw, 1112)[0]
        if (struct.unpack_from("<I", raw, 1048)[0] != 2 or self.blocks*4096 != len(raw) or
                struct.unpack_from("<III", raw, 1116) != features or struct.unpack_from("<H", raw, 1082)[0] != 1 or
                not 128 <= self.inode_size <= 512 or self.inode_size & (self.inode_size-1)):
            raise ValueError("BM1391 filesystem geometry/features/state differs")
        if struct.unpack_from("<I", raw, 1056)[0] < self.blocks or struct.unpack_from("<I", raw, 1064)[0] != self.inodes:
            raise ValueError("one exact BM1391 block/inode group required")
        self.block_bitmap, self.inode_bitmap, self.table = struct.unpack_from("<III", raw, 4096)
        if not all(1 <= value < self.blocks for value in (self.block_bitmap, self.inode_bitmap, self.table)):
            raise ValueError("filesystem metadata leaves partition")
        self.uuid = str(uuid.UUID(bytes=raw[1128:1144]))
        expected_label = data_label if data else root_label
        if raw[1144:1160].rstrip(b"\0") != expected_label or self.uuid == str(uuid.UUID(int=0)):
            raise ValueError("BM1391 filesystem label/UUID differs")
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

    def contents(self, number, *, maximum=32*1024*1024, directory=False, expected_links=1,
                 allow_sparse=False):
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
        allow_sparse = allow_sparse and not directory and not self.data and not (flags & 0x80000)

        def add(block):
            if allow_sparse and block == 0:
                blocks.append(0)
                return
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
                if allow_sparse and block == 0:
                    blocks.extend([0] * min(needed - len(blocks), 1024 ** depth))
                    return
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
        if 0 in blocks:
            # A zero ext2 pointer represents a hole. Account for the mapped data,
            # indirect blocks and any external attributes before supplying zeros.
            attributes = struct.unpack_from("<I", inode, 104)[0]
            if attributes:
                if attributes in seen:
                    raise ValueError("inode attribute block aliases file data or metadata")
                self.block(attributes)
                seen.add(attributes)
            if struct.unpack_from("<I", inode, 28)[0] != len(seen) * (4096 // 512):
                raise ValueError("sparse inode allocation differs from its block tree")
        zero_block = bytes(4096)
        return b"".join(self.block(block) if block else zero_block for block in blocks)[:size]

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

    def read(self, path, maximum=32*1024*1024, *, expected_links=1, allow_sparse=False):
        number = self.find(path)
        if number is None: raise ValueError("required BM1391 root file absent: "+path)
        return self.contents(number, maximum=maximum, expected_links=expected_links,
                             allow_sparse=allow_sparse)


# Populated only from a reviewed current native ARM build, never from the
# candidate's own metadata. Component-only images cannot supply this authority.
# Checkpoint15: independently inspected actual static ARM artifacts and complete
# cards. Receipt: evidence/i02/bm1391-actual-artifact-review-v4.json. These pins
# authorize exact offline composition; signing and physical validation are separate.
REVIEWED_RUNTIME_PINS: dict[str, dict] = {
    "dcentrald": {"bytes": 26420952, "sha256": "6659798b7316ff2e95ed9307ed4495790c9680df3b9ed392d85493363c079048"},
    "dcentos-init": {"bytes": 465556, "sha256": "43eb43dcedb44177aec1e501ff5af19f42669bc1870cdcedcc50630c22b324b3"},
    "dcentos-discovery": {"bytes": 1011180, "sha256": "72b1a5fa09d4dd04d137c5329d6f8484359182d3e1f3099060837dd81ae88369"},
}
# Whole reviewed roots close the remainder of the inherited userspace, including
# startup files outside the explicit independently checked BM1391 overlay.
REVIEWED_ROOT_PINS: dict[str, tuple[dict, ...]] = {
    "am1-s15": ({"bytes": 134217728, "sha256": "5be115afa6050892b50403e1b9ecb8c16d4ba18f50884a28b97bd2af2ff377ce",
                 "runtime": REVIEWED_RUNTIME_PINS},),
    "am1-t15": ({"bytes": 134217728, "sha256": "a97675530b35d7ad911d9115d2a9f29c32fa029381025919b3ada712db092336",
                 "runtime": REVIEWED_RUNTIME_PINS},),
}
class ExtFiles(_ExtFiles):
    """Historical BM1391 labels and geometry remain an exact public contract."""
    def __init__(self, raw: bytes, *, data: bool = False):
        super().__init__(raw, data=data, root_label=b"DCENT_BM1391_RT", data_label=b"DCENT_BM1391_DT")


SOURCE_HOOKS: dict[str, str] = {
    "etc/dcentos-early-init.sh": "e6c59325be47777cf513345ade5fe89348ae23a390c9fb8c17ce35483d81e44d",
    "etc/default/dropbear": "73ca6f6abfb640fb83043673fd955edd0bf2ca4fa5864ba0776d82a5c13f5e14",
    "etc/init.d/S12fpga_identity": "eaf13c1676e92f6cc9fb2c79dec2ddaf724d77532b5a4562198bf9470d72ab9c",
    "etc/init.d/S45persistent": "120fcca9500c397db81b51b655cd5e13c2102211b03c212d527a2f13a16fd028",
    "etc/init.d/S46bm1391_ssh": "7b63398103c30d9a18f1856c63e34e6b8d11586647a0620bdbe00d4a5774ea9a",
    "etc/init.d/S50dropbear": "a216df4737ca71405ad87ff61de9082a9f89b1b8a7d9d43126ca0f8462fb5d49",
    "etc/init.d/S82dcentrald": "6435109be795c46b33675f85ff218f558579be325456fde3ec8d73fde6cf1f4c",
    "usr/libexec/dcentos/bm1391-fabric-identity.sh": "425a31b10573ca5a8167d3d649d119e8cd86f8f45f54ac37223b3a28d8c3f30c",
    "usr/libexec/dcentos/bm1391-sd-ready.sh": "72acc1a196e3883c1d98bd52d0ddce0473e6233acd43555afa2e2660eef86ec6",
    "usr/libexec/dcentos/dcentrald-deploy-recovery.sh": "cb09a1cbd12a35e538d957ff7f54f9691dcb07b391323655c856fb63d2e82fe9",
    "usr/libexec/dcentos/dcentrald-deploy-upgrade-guard.sh": "40a8c722cd1b19af84d8f3280d6ceb3f850707e723aa032cba80f469f9c5437b",
    "usr/libexec/dcentos/dcentrald-fan-custody.sh": "7dc6f023878d70a2dfec11cc71913fbf410311b19ddec66441f96337c9b93912",
    "usr/libexec/dcentos/dcentrald-hw-unresolved-env.sh": "0b6de366f77ba0e7f755aeacfb159d1c459a36a0f0c868a77063826788a9d7b9",
    "usr/libexec/dcentos/dcentrald-process-identity.sh": "b35e5fc8f45dd88feeaef48497168e39a1efc7ca1e8bdff9d9173dc0bbe0789b",
    "usr/libexec/dcentos/dcentrald-session-latch.sh": "a8e96f1409aaafe76061a00989917473853e9f2648bbe257f427e2cfa5dba39d",
    "usr/sbin/dcent-enable-ssh": "ef851aaa061de0c8bc6d04e97170924da05bfdcc3f98859772d5d52179fc3074"
}
SUPERVISOR_HOOK = "etc/init.d/S82dcentrald"
CURRENT_SOURCE_HOOKS = {
    **SOURCE_HOOKS,
    SUPERVISOR_HOOK: "ac520d2cde400a39a5cbdffb70d20babc2f8dac80a016e24cc8a7383e8d2b4e9",
    "usr/libexec/dcentos/dcentrald-process-identity.sh": "6f83987dada84b76f9092ace8b4ddd510d78da66a49df388c440b429831d9068",
    "usr/libexec/dcentos/dcentrald-session-latch.sh": "91666e0b5d595f8d6cff232376a941de97aa4c61edaf2303f089a003b2c0da52",
}
V0110_SOURCE_HOOKS = {
    **SOURCE_HOOKS,
    "etc/dcentos-early-init.sh": "ee75c091c97f264906de558fc0a7c06e38e313c07224938b80f36d016273da39",
    SUPERVISOR_HOOK: "7e41b2ea40befaa643453efce0de8c55aaf9f7ede792772f7a60663eed74ea61",
    "usr/libexec/dcentos/dcentrald-fan-custody.sh": "89dd180bc3db38916ac47f0c69770bba3d653f1060a7d230105bfb747e9c7a74",
    "usr/libexec/dcentos/dcentrald-process-identity.sh": "fb0b277bea735fdebf3cdb33c249c33a3a7f5d434dd32b62680c8079f444730a",
    "usr/libexec/dcentos/dcentrald-session-latch.sh": "b09589a60d35e2fc438b704ce451b3a87eeeed834417459ad5c057a19dde55a1",
}


def _validate_startup_profile(root: ExtFiles, target: str) -> None:
    if not SOURCE_HOOKS:
        raise ValueError("reviewed BM1391 startup source pins unavailable")
    observed = {name: sha(root.read(name, 128 * 1024)) for name in SOURCE_HOOKS}
    if observed[SUPERVISOR_HOOK] == V0110_SOURCE_HOOKS[SUPERVISOR_HOOK]:
        pins = V0110_SOURCE_HOOKS
        single_config = V0110_CONFIG_PINS[target]
    elif observed[SUPERVISOR_HOOK] == CURRENT_SOURCE_HOOKS[SUPERVISOR_HOOK]:
        pins = CURRENT_SOURCE_HOOKS
        single_config = CURRENT_CONFIG_PINS[target]
    else:
        pins = SOURCE_HOOKS
        single_config = None
    for name, digest in pins.items():
        if observed[name] != digest:
            raise ValueError("BM1391 startup source differs: " + name)

    normal = "etc/dcentrald.toml"
    experimental = "etc/dcentrald-experimental.toml"
    if single_config is not None:
        if root.find(experimental) is not None:
            raise ValueError("current BM1391 startup requires a single baked root config")
        configs = ((normal, single_config),)
    else:
        configs = zip((normal, experimental), CONFIG_PINS[target])
    for name, digest in configs:
        if sha(root.read(name, 16384)) != digest:
            raise ValueError("target-specific idle-first BM1391 root config differs")


def boot_identity(files, target):
    for name, (size, digest) in SOURCE_PINS.items():
        if len(files[name]) != size or sha(files[name]) != digest:
            raise ValueError("exact independently pinned BM1391 boot input differs: "+name)
    boot = files["BOOT.BIN"]
    pointer = struct.unpack_from("<I", boot, 0x9c)[0]
    header = struct.unpack_from("<16I", boot, pointer+64)
    if (sum(header) & 0xffffffff != 0xffffffff or header[5]*4 != 104256 or
            header[0]*4 != 2083744 or boot[104256:2188000] != files["bm1391-system.bin"]):
        raise ValueError("BM1391 resident FPGA partition differs")
    fit = parse_fdt(files["bm1391-fabric.itb"], limits=FdtLimits(max_total_bytes=4*1024*1024, max_property_bytes=3*1024*1024))
    if (fit.require_property("/images/bm1391-raw", "data") != files["bm1391-system.bin"] or
            fit.require_property("/images/bm1391-raw/hash-1", "algo") != b"sha256\0" or
            fit.require_property("/images/bm1391-raw/hash-1", "value") != bytes.fromhex(BITSTREAM_SHA256)):
        raise ValueError("BM1391 FIT raw payload/hash differs")
    if sha(files["uEnv.txt"]) != ENV_PINS[target]:
        raise ValueError("target-specific BM1391 SD boot commands differ")
    dt = parse_fdt(files["devicetree.dtb"])
    properties = {node.path+":"+prop.name: prop.value for node in dt.nodes for prop in node.properties}
    def cells(*values): return struct.pack(">"+"I"*len(values), *values)
    watchdog = "/amba@0/watchdog@f8005000:"
    additions = {watchdog+"compatible": b"cdns,wdt-r1p2\0", watchdog+"clocks": cells(2, 45),
                 watchdog+"interrupt-parent": cells(3), watchdog+"interrupts": cells(0, 9, 1),
                 watchdog+"reg": cells(0xf8005000, 0x1000), watchdog+"timeout-sec": cells(60),
                 watchdog+"reset-on-timeout": b"", "/reserved-memory:#address-cells": cells(1),
                 "/reserved-memory:#size-cells": cells(1), "/reserved-memory:ranges": b"",
                 "/reserved-memory/bm1391-dma@f000000:reg": cells(0xf000000, 0x1000000),
                 "/reserved-memory/bm1391-dma@f000000:compatible": b"dcent,bm1391-stock-fpga-dma\0",
                 "/reserved-memory/bm1391-dma@f000000:no-map": b""}
    for name, value in additions.items():
        if properties.pop(name, None) != value:
            raise ValueError("exact BM1391 watchdog/DMA property differs: "+name)
    old_nodes = {node.path for node in dt.nodes} - {"/amba@0/watchdog@f8005000", "/reserved-memory", "/reserved-memory/bm1391-dma@f000000"}
    if sha(json.dumps(sorted(old_nodes), separators=(",", ":")).encode()) != STOCK_NODE_PATHS_SHA256:
        raise ValueError("unrelated BM1391 source DT nodes differ")
    encoded = json.dumps({name: value.hex() for name, value in properties.items()}, sort_keys=True, separators=(",", ":")).encode()
    if sha(encoded) != STOCK_PROPERTIES_SHA256 or dt.reservations:
        raise ValueError("unrelated BM1391 source DT properties/reservations differ")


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
    if root.uuid == data.uuid or data.uuid != DATA_UUIDS[target] or (not current_snapshot and data_names != {".", "..", "lost+found"}):
        raise ValueError("fresh separate BM1391 data filesystem required")
    if data_directory.get(".") != 2 or data_directory.get("..") != 2:
        raise ValueError("data filesystem root directory identity differs")
    if not current_snapshot and set(data.entries(data_directory["lost+found"])) != {".", ".."}:
        raise ValueError("fresh empty BM1391 lost+found required")
    identities = {"board_target": target, "board_family": "am1", "platform": "zynq-bm1391-stock",
                  "bm1391-bitstream.sha256": BITSTREAM_SHA256, "bm1391-root-uuid": root.uuid,
                  "bm1391-data-uuid": data.uuid, "release-image": "release_image=1"}
    for name, value in identities.items():
        if root.read("etc/dcentos/"+name, 256) != (value+"\n").encode():
            raise ValueError("BM1391 root identity/UUID differs: "+name)
    _validate_startup_profile(root, target)
    forbidden = ("data/dcentrald.toml", "data/dcentrald", "data/dcentrald-experimental.toml", "etc/dcentos/external-media-ephemeral-root",
                 "etc/dcentos/xil25-seed", "etc/default/dcentrald-am2-xil-env", "etc/dcentrald/xil_override.toml",
                 "etc/dcentos/rail_gpio", "etc/dcentos/psu_config", "etc/dcentos/partial_yield_floor",
                 "usr/libexec/dcentos/am2-fabric-identity.sh", "usr/libexec/dcentos/am2-native-ota.sh")
    forbidden += tuple("etc/init.d/"+name for name in ("S10udevd", "S10modules", "S11modules", "S15pic_boot", "S37board_setup",
                                                     "S37bitmainer_setup", "S50telnet", "S81dcentos-xil25-seed", "S99upgrade", "S99verify"))
    for name in forbidden:
        if root.find(name) is not None:
            raise ValueError("foreign or NAND/persistent override in BM1391 image: "+name)
    recorded = json.loads(root.read("etc/dcentos/bm1391-runtime-inputs.json", 16384), object_pairs_hook=_unique)
    if set(recorded) != {"dcentrald", "dcentos-init", "dcentos-discovery"}:
        raise ValueError("complete BM1391 runtime inventory required")
    daemon = root.find("usr/bin/dcentrald")
    if daemon is None or root.find("usr/local/bin/dcentrald") != daemon:
        raise ValueError("BM1391 canonical daemon paths must share one inode with exactly two links")
    # The boot helper and supervisor deliberately use the same reviewed bytes.
    # This is the sole protected file allowed to have more than one link.
    if struct.unpack_from("<H", root.inode(daemon), 26)[0] != 2:
        raise ValueError("BM1391 canonical daemon paths must share one inode with exactly two links")
    observed = {}
    for name in recorded:
        raw = root.read("sbin/init" if name == "dcentos-init" else "usr/bin/"+name,
                        expected_links=2 if name == "dcentrald" else 1)
        arm_executable(raw)
        observed[name] = {"bytes": len(raw), "sha256": sha(raw)}
        if observed[name] != recorded[name]: raise ValueError("embedded runtime inventory differs: "+name)
        if name != "dcentos-discovery" and root.read("etc/dcentos/"+name+".sha256", 65) != (sha(raw)+"\n").encode():
            raise ValueError("runtime startup hash marker differs: "+name)
    reviewed = bool(REVIEWED_RUNTIME_PINS) and observed == REVIEWED_RUNTIME_PINS
    root_record = {"bytes": len(root_bytes), "sha256": sha(root_bytes), "runtime": observed}
    root_reviewed = root_record in REVIEWED_ROOT_PINS.get(target, ())
    return {"root_uuid": root.uuid, "data_uuid": data.uuid, "runtime": observed,
            "current_native_runtime_reviewed": reviewed, "complete_root_artifact_reviewed": root_reviewed}


def validate_bm1391_image(path: Path, target: str, *, current_snapshot=False) -> dict:
    if target not in TARGETS:
        raise ValueError("exact am1-s15 or am1-t15 target required")
    def artifacts(manifest):
        required = {*BOOT_NAMES, "rootfs.ext2", "data.ext4"}
        actual = manifest.get("artifacts")
        if not isinstance(actual, dict) or not required <= set(actual) <= required | {"boot.vfat"}:
            raise ValueError("complete BM1391 image artifacts required; boot components alone are insufficient")
        for name, record in actual.items():
            if (not isinstance(record, dict) or set(record) != {"bytes", "sha256"} or type(record["bytes"]) is not int or
                    record["bytes"] <= 0 or not isinstance(record["sha256"], str) or len(record["sha256"]) != 64 or
                    any(char not in "0123456789abcdef" for char in record["sha256"])):
                raise ValueError("invalid BM1391 artifact record: "+name)
    path = Path(path).absolute()
    if path.is_dir(): path = path/"dcentos-sd.img"
    if path != path.resolve(): raise ValueError("direct canonical image path required")
    before = _regular(path, IMAGE_BYTES)
    if before.st_size != IMAGE_BYTES: raise ValueError("exact BM1391 three-partition image size required")
    manifest_path = Path(str(path)+".manifest.json")
    manifest_before = _regular(manifest_path, 1024**2)
    with _open_regular(manifest_path, manifest_before) as stream:
        manifest_raw = stream.read(1024**2+1)
    manifest = json.loads(manifest_raw, object_pairs_hook=_unique)
    required = {"schema": SCHEMA, "target": target+"-sd-standalone", "board_target": target,
                "install_scope": "external_media_boot", "requires_sd_present": True,
                "nand_writes": False, "physical_qualification": "pending", "boot_artifacts_complete": True,
                "image": path.name, "image_size_bytes": IMAGE_BYTES}
    if not isinstance(manifest, dict): raise ValueError("BM1391 manifest object required")
    for name, value in required.items():
        if type(manifest.get(name)) is not type(value) or manifest[name] != value:
            raise ValueError("BM1391 manifest does not match selected route: "+name)
    if manifest.get("allow_incomplete") is True: raise ValueError("complete BM1391 image required")
    artifacts(manifest)
    if (manifest["artifacts"]["data.ext4"]["bytes"] != 67108864 or not isinstance(manifest.get("image_sha256"), str) or
            len(manifest["image_sha256"]) != 64 or any(char not in "0123456789abcdef" for char in manifest["image_sha256"])):
        raise ValueError("bounded data partition and image digest required")
    expected = [{"index": index+1, "start_sector": start, "sectors": count, "type": kind}
                for index, (start, count, kind) in enumerate(PARTITIONS)]
    if manifest.get("partitions") != expected: raise ValueError("BM1391 partition manifest differs")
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
        raise ValueError("BM1391 image SHA256 differs from manifest")
    validated = {"image_path": str(path), "manifest_path": str(manifest_path), "board_target": target,
                 "image_sha256": image_digest, "image_bytes": len(raw), "manifest_sha256": sha(manifest_raw),
                 "proof_scope": "independent_boot_root_and_observed_data" if current_snapshot else "local_image_manifest_integrity",
                 "release_authentication_verified": False, "current_snapshot": current_snapshot}
    mbr = bytearray(512)
    for index, (start, count, kind) in enumerate(PARTITIONS):
        struct.pack_into("<B3sB3sII", mbr, 446+index*16, 0x80 if index == 0 else 0,
                         b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)
    mbr[510:] = b"\x55\xaa"
    if raw[:512] != mbr or any(raw[512:2048*512]): raise ValueError("exact BM1391 MBR/gap differs")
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
    if (manifest.get("root_uuid") != identity["root_uuid"] or manifest.get("data_uuid") != identity["data_uuid"]):
        raise ValueError("manifest filesystem UUID differs from independent inspection")
    # SD-ADV-L2: a manifest-claimed boot FAT VBR serial must equal the
    # inspected bytes (absent stays admissible for pre-field manifests).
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
            "lifecycle": "SD must remain inserted; power off and remove it to return to original NAND firmware"}


def prepare_bm1391_media(path: Path, target: str, *, output: Path | None = None,
                          operation: str = "prepare", current_image: Path | None = None) -> dict:
    if operation not in ("prepare", "update", "recovery"): raise ValueError("prepare, update or recovery required")
    if operation == "update" and current_image is None: raise ValueError("SD update requires the exact current image and manifest")
    if operation != "update" and current_image is not None: raise ValueError("current image is only valid for SD update")
    current = validate_bm1391_image(current_image, target, current_snapshot=True) if current_image is not None else None
    candidate = validate_bm1391_image(path, target)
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
    checked = validate_bm1391_image(destination, target, current_snapshot=current is not None)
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
