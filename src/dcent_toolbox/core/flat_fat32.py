"""Read one bounded flat FAT32 boot partition without mounting or extracting.

The caller supplies exact file names and size ceilings for its own format.
This decoder grants no board, boot, update, or device-writing authority.
"""

from __future__ import annotations

import struct


def read_flat_fat32(
    raw: bytes, *, label: str, limits: dict[str, int], partition_bytes: int = 96 * 1024**2
) -> dict[str, bytes]:
    if (
        not isinstance(raw, bytes)
        or partition_bytes not in (33 * 1024**2, 96 * 1024**2)
        or len(raw) != partition_bytes
        or raw[510:512] != b"\x55\xaa"
        or not 1 <= len(limits) <= 32
        or not 1 <= len(label) <= 11
        or not label.isascii()
    ):
        raise ValueError("exact bounded native SD FAT32 input required")
    if any(
        not isinstance(name, str)
        or not name
        or name in (".", "..")
        or any(c in name for c in "/\\\0")
        or type(limit) is not int
        or not 1 <= limit <= 48 * 1024 * 1024
        for name, limit in limits.items()
    ):
        raise ValueError("explicit bounded boot-file contract required")
    if len({name.casefold() for name in limits}) != len(limits):
        raise ValueError("case-folded boot names must be unique")
    bps, spc, reserved, fats = struct.unpack_from("<HBHB", raw, 11)
    roots = struct.unpack_from("<H", raw, 17)[0]
    short_sectors = struct.unpack_from("<H", raw, 19)[0]
    small_fat = struct.unpack_from("<H", raw, 22)[0]
    sectors, fat_sectors = struct.unpack_from("<II", raw, 32)
    flags, version = struct.unpack_from("<HH", raw, 40)
    root_cluster = struct.unpack_from("<I", raw, 44)[0]
    fsinfo, backup = struct.unpack_from("<HH", raw, 48)
    if (
        bps != 512
        or spc not in (1, 2)
        or not 8 <= reserved <= 128
        or fats != 2
        or roots
        or short_sectors
        or small_fat
        or flags
        or version
        or sectors * bps != len(raw)
        or not fat_sectors
        or raw[71:82] != label.encode().ljust(11, b" ")
        or raw[82:90] != b"FAT32   "
        or fsinfo != 1
        or backup != 6
        or raw[backup * bps : (backup + 1) * bps] != raw[:bps]
    ):
        raise ValueError("FAT32 boot geometry, backup or label differs")
    data_sector = reserved + fats * fat_sectors
    cluster_size = bps * spc
    clusters = (sectors - data_sector) // spc
    if not 65525 <= clusters < 0x0FFFFFF5 or fat_sectors * bps < (clusters + 2) * 4:
        raise ValueError("invalid FAT32 allocation geometry")
    info = raw[fsinfo * bps : (fsinfo + 1) * bps]
    if (
        struct.unpack_from("<I", info)[0] != 0x41615252
        or struct.unpack_from("<I", info, 484)[0] != 0x61417272
        or struct.unpack_from("<I", info, 508)[0] != 0xAA550000
    ):
        raise ValueError("FAT32 FSInfo signatures differ")
    free, next_free = struct.unpack_from("<II", info, 488)
    if (free != 0xFFFFFFFF and free > clusters) or (
        next_free != 0xFFFFFFFF and not 2 <= next_free <= clusters + 1
    ):
        raise ValueError("FAT32 FSInfo allocation hints leave partition")
    fat = raw[reserved * bps : (reserved + fat_sectors) * bps]
    if fat != raw[(reserved + fat_sectors) * bps : data_sector * bps]:
        raise ValueError("FAT32 copies disagree")
    first, second = struct.unpack_from("<II", fat)
    if (first & 0x0FFFFFFF) != (0x0FFFFF00 | raw[21]) or (second & 0x0FFFFFFF) != 0x0FFFFFFF:
        raise ValueError("FAT32 reserved allocation entries differ")

    def chain(first_cluster, maximum):
        values, seen = [], set()
        while 2 <= first_cluster < 0x0FFFFFF8:
            if first_cluster > clusters + 1 or first_cluster in seen or len(values) >= maximum:
                raise ValueError("FAT32 chain loops, overruns or exceeds file bound")
            seen.add(first_cluster)
            values.append(first_cluster)
            first_cluster = struct.unpack_from("<I", fat, first_cluster * 4)[0] & 0x0FFFFFFF
        if first_cluster < 0x0FFFFFF8:
            raise ValueError("invalid FAT32 chain terminator")
        return values

    def contents(values):
        return b"".join(
            raw[
                data_sector * bps + (value - 2) * cluster_size : data_sector * bps
                + (value - 1) * cluster_size
            ]
            for value in values
        )

    root_chain = chain(root_cluster, 65536 // cluster_size)
    directory = contents(root_chain)
    owned, files, long_names, remaining, checksum = set(root_chain), {}, {}, 0, None
    volume_count = 0
    ended = False
    for position in range(0, len(directory), 32):
        entry = directory[position : position + 32]
        if entry[0] == 0:
            if remaining or long_names or any(directory[position:]):
                raise ValueError("unfinished name or hidden entries after FAT directory end")
            ended = True
            break
        if entry[0] == 0xE5:
            raise ValueError("deleted entries are outside the fresh boot-partition contract")
        if entry[11] == 0x0F:
            number = entry[0] & 0x1F
            if entry[0] & ~0x5F:
                raise ValueError("invalid long-name flag")
            if entry[0] & 0x40:
                if remaining or long_names or not 1 <= number <= 20:
                    raise ValueError("invalid long-name start")
                remaining, checksum = number, entry[13]
            if (
                not remaining
                or number != remaining
                or entry[13] != checksum
                or entry[12]
                or entry[26:28] != b"\0\0"
            ):
                raise ValueError("long-name order/checksum differs")
            long_names[number] = entry[1:11] + entry[14:26] + entry[28:32]
            remaining -= 1
            continue
        if entry[11] & 0x08:
            if long_names or entry[11] != 8 or entry[:11] != label.encode().ljust(11, b" "):
                raise ValueError("unexpected volume label entry")
            volume_count += 1
            continue
        if entry[11] & 0xD8 or remaining or len(files) >= len(limits):
            raise ValueError("bounded flat boot directory required")
        if long_names:
            actual = 0
            for value in entry[:11]:
                actual = (((actual & 1) << 7) + (actual >> 1) + value) & 255
            if actual != checksum:
                raise ValueError("short/long name checksum differs")
            encoded = b"".join(long_names[n] for n in sorted(long_names))
            try:
                decoded = encoded.decode("utf-16le")
            except UnicodeDecodeError as error:
                raise ValueError("invalid UTF-16 long name") from error
            if "\0" in decoded:
                name, padding = decoded.split("\0", 1)
                if any(c != "\uffff" for c in padding):
                    raise ValueError("invalid long-name padding")
            else:
                name = decoded
        else:
            try:
                base = entry[:8].decode("ascii").rstrip()
                extension = entry[8:11].decode("ascii").rstrip()
            except UnicodeDecodeError as error:
                raise ValueError("ASCII short name required") from error
            if entry[12] & 8:
                base = base.lower()
            if entry[12] & 16:
                extension = extension.lower()
            name = base + ("." + extension if extension else "")
        long_names, checksum = {}, None
        if name not in limits or name in files or name.casefold() in {n.casefold() for n in files}:
            raise ValueError("unknown or duplicate boot file")
        first_cluster = (struct.unpack_from("<H", entry, 20)[0] << 16) | struct.unpack_from(
            "<H", entry, 26
        )[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        if not 1 <= size <= limits[name]:
            raise ValueError("boot file size exceeds its exact bound")
        needed = (size + cluster_size - 1) // cluster_size
        values = chain(first_cluster, needed)
        if len(values) != needed or owned.intersection(values):
            raise ValueError("boot file cluster length/ownership differs")
        owned.update(values)
        content = contents(values)
        if any(content[size:]):
            raise ValueError("nonzero file allocation tail")
        files[name] = content[:size]
    if not ended or volume_count != 1 or set(files) != set(limits):
        raise ValueError("complete exact boot directory required")
    allocated = {
        number
        for number in range(2, clusters + 2)
        if struct.unpack_from("<I", fat, number * 4)[0] & 0x0FFFFFFF
    }
    if allocated != owned:
        raise ValueError("unowned allocated FAT clusters")
    if free != 0xFFFFFFFF and free != clusters - len(allocated):
        raise ValueError("FAT32 free-cluster counter differs")
    return files
