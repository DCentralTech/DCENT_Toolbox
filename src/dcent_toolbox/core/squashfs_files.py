"""Bounded read-only SquashFS v4 file content decoder for native SD roots.

This independently decodes gzip/XZ metadata, inodes, directories, file blocks
and fragments. It does not mount or extract paths, run a helper, or qualify a
particular firmware. The caller must bind complete root/source/runtime pins.
Extended attributes are intentionally outside this producer/reader contract.
"""

from __future__ import annotations

from dataclasses import dataclass
from collections import OrderedDict
import hashlib
import lzma
import struct
import zlib

INVALID = 0xFFFFFFFFFFFFFFFF
NO_FRAGMENT = 0xFFFFFFFF
MAX_IMAGE = 64 * 1024 * 1024
MAX_FILE = 48 * 1024 * 1024
MAX_INODES = 32768
MAX_METADATA = 16 * 1024 * 1024
MAX_CONTENT = 256 * 1024 * 1024


@dataclass(frozen=True)
class Inode:
    reference: int
    number: int
    kind: int
    mode: int
    uid: int
    gid: int
    nlink: int
    size: int = 0
    start: int = 0
    offset: int = 0
    fragment: int = NO_FRAGMENT
    block_sizes: tuple[int, ...] = ()
    target: bytes = b""
    parent: int = 0
    device: int = 0
    directory_indexes: tuple[tuple[int, int, bytes], ...] = ()


class SquashfsFiles:
    """Decode one bounded immutable bytes object; paths never reach the host."""

    def __init__(self, raw: bytes):
        if not isinstance(raw, bytes) or not 96 <= len(raw) <= MAX_IMAGE:
            raise ValueError("bounded immutable SquashFS bytes required")
        values = struct.unpack_from("<5I6H8Q", raw)
        (
            magic,
            self.inode_count,
            _created,
            self.block_size,
            self.fragment_count,
            self.compressor,
            block_log,
            flags,
            id_count,
            major,
            minor,
            self.root_reference,
            self.used,
            id_index,
            xattr_index,
            self.inode_start,
            self.directory_start,
            fragment_index,
            lookup_index,
        ) = values
        if (
            magic != 0x73717368
            or (major, minor) != (4, 0)
            or self.compressor not in (1, 4)
            or self.block_size
            not in (4096, 8192, 16384, 32768, 65536, 131072, 262144, 524288, 1048576)
            or self.block_size != 1 << block_log
            or flags & ~0x0FFF
            or not 1 <= self.inode_count <= MAX_INODES
            or not 1 <= id_count <= 256
            or self.fragment_count > MAX_INODES
            or not 96 <= self.inode_start < self.directory_start < self.used <= len(raw)
            or xattr_index != INVALID
            or any(raw[self.used :])
        ):
            raise ValueError("unsupported or inconsistent SquashFS superblock")
        self.raw = raw
        self._metadata_bytes = 0
        self._metadata_cache: dict[int, tuple[bytes, int]] = {}
        self._inodes: dict[int, Inode] = {}
        self._numbers: dict[int, int] = {}
        self._fragment_cache: OrderedDict[int, bytes] = OrderedDict()
        ids, id_start = self._index_table(id_index, id_count * 4, self.used)
        self.ids = struct.unpack("<" + "I" * id_count, ids)
        later_start = id_start
        if lookup_index != INVALID:
            lookup, later_start = self._index_table(lookup_index, self.inode_count * 8, later_start)
            self.lookup = struct.unpack("<" + "Q" * self.inode_count, lookup)
        else:
            self.lookup = None
        if self.fragment_count:
            fragments, later_start = self._index_table(
                fragment_index, self.fragment_count * 16, later_start
            )
            self.fragments = tuple(
                struct.unpack_from("<QII", fragments, n * 16) for n in range(self.fragment_count)
            )
            for start, size, unused in self.fragments:
                if (
                    unused
                    or size & ~0x1FFFFFF
                    or not size & 0xFFFFFF
                    or size & 0xFFFFFF > self.block_size
                ):
                    raise ValueError("invalid fragment entry")
                self._range(start, size & 0xFFFFFF, 96, self.inode_start)
        else:
            if fragment_index not in (INVALID, later_start):
                raise ValueError("unexpected empty fragment table")
            self.fragments = ()
        if later_start <= self.directory_start:
            raise ValueError("directory metadata extent is empty or overlaps tables")
        self.inode_frames = self._frames(self.inode_start, self.directory_start)
        self.directory_frames = self._frames(self.directory_start, later_start)
        if self.inode(self.root_reference).kind != 1:
            raise ValueError("SquashFS root must be a directory")

    def _range(self, start, count, lower=0, upper=None):
        upper = self.used if upper is None else upper
        if (
            not isinstance(start, int)
            or not isinstance(count, int)
            or start < lower
            or count < 0
            or start + count > upper
        ):
            raise ValueError("SquashFS extent outside its admitted region")
        return self.raw[start : start + count]

    def _decompress(self, packed: bytes, limit: int) -> bytes:
        try:
            if self.compressor == 1:
                decoder = zlib.decompressobj()
                output = decoder.decompress(packed, limit + 1)
                if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
                    raise ValueError("incomplete or trailing gzip-compressor block")
            else:
                decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=128 * 1024 * 1024)
                output = decoder.decompress(packed, max_length=limit + 1)
                if not decoder.eof or decoder.unused_data:
                    raise ValueError("incomplete or trailing XZ block")
        except (zlib.error, lzma.LZMAError) as error:
            raise ValueError("invalid compressed SquashFS block") from error
        if not output or len(output) > limit:
            raise ValueError("decompressed SquashFS block exceeds bound")
        return output

    def _metadata(self, start, end):
        if start in self._metadata_cache:
            output, following = self._metadata_cache[start]
            if following > end:
                raise ValueError("metadata crosses table boundary")
            return output, following
        encoded = struct.unpack("<H", self._range(start, 2, self.inode_start, end))[0]
        size = encoded & 0x7FFF
        if not 1 <= size <= 8192:
            raise ValueError("invalid metadata frame size")
        packed = self._range(start + 2, size, self.inode_start, end)
        output = packed if encoded & 0x8000 else self._decompress(packed, 8192)
        self._metadata_bytes += len(output)
        if self._metadata_bytes > MAX_METADATA:
            raise ValueError("metadata decoding budget exceeded")
        result = (output, start + 2 + size)
        self._metadata_cache[start] = result
        return result

    def _index_table(self, index, byte_count, expected_end):
        blocks = (byte_count + 8191) // 8192
        encoded = self._range(index, blocks * 8, self.directory_start, expected_end)
        if index + blocks * 8 != expected_end:
            raise ValueError("indexed table does not end at its exact next-table boundary")
        pointers = struct.unpack("<" + "Q" * blocks, encoded)
        if not pointers or tuple(sorted(set(pointers))) != pointers:
            raise ValueError("unique ordered metadata index required")
        output = bytearray()
        for number, pointer in enumerate(pointers):
            expected = min(8192, byte_count - number * 8192)
            end = pointers[number + 1] if number + 1 < blocks else index
            decoded, following = self._metadata(pointer, end)
            if len(decoded) != expected or following != end:
                raise ValueError("indexed metadata table length differs")
            output.extend(decoded)
        return bytes(output), pointers[0]

    def _frames(self, start, end):
        frames = {}
        cursor = start
        while cursor < end:
            output, following = self._metadata(cursor, end)
            frames[cursor - start] = (output, following - start)
            cursor = following
        if cursor != end:
            raise ValueError("metadata frame boundary mismatch")
        return frames

    @staticmethod
    def _read_metadata(frames, block, offset, size):
        if (
            size < 0
            or size > MAX_METADATA
            or block not in frames
            or not 0 <= offset < len(frames[block][0])
        ):
            raise ValueError("invalid metadata reference")
        output = bytearray()
        while len(output) < size:
            if block not in frames:
                raise ValueError("metadata reference crosses table end")
            data, following = frames[block]
            take = min(size - len(output), len(data) - offset)
            output.extend(data[offset : offset + take])
            block, offset = following, 0
        return bytes(output)

    def inode(self, reference: int) -> Inode:
        if reference in self._inodes:
            return self._inodes[reference]
        if not isinstance(reference, int) or not 0 <= reference < 1 << 64:
            raise ValueError("invalid inode reference")
        block, offset = reference >> 16, reference & 0xFFFF

        def read(size):
            return self._read_metadata(self.inode_frames, block, offset, size)

        kind, mode, uid, gid, _time, number = struct.unpack("<HHHHII", read(16))
        if (
            not 1 <= kind <= 14
            or mode & ~0xFFF
            or uid >= len(self.ids)
            or gid >= len(self.ids)
            or not 1 <= number <= self.inode_count
            or number in self._numbers
        ):
            raise ValueError("invalid or aliased inode identity")
        base = dict(
            reference=reference,
            number=number,
            kind=kind if kind <= 7 else kind - 7,
            mode=mode,
            uid=self.ids[uid],
            gid=self.ids[gid],
            nlink=1,
        )
        if kind in (1, 8):
            directory_indexes = []
            if kind == 1:
                start, links, size, position, parent = struct.unpack_from("<IIHHI", read(32), 16)
            else:
                links, size, start, parent, indexes, position, xattr = struct.unpack_from(
                    "<IIIIHHI", read(40), 16
                )
                if xattr != NO_FRAGMENT or indexes > 1024:
                    raise ValueError("unsupported directory index/xattr")
                cursor = 40
                previous_index, previous_name = -1, b""
                for _ in range(indexes):
                    index, index_block, name_size = struct.unpack_from(
                        "<III", read(cursor + 12), cursor
                    )
                    if name_size > 255 or not previous_index < index < size - 3:
                        raise ValueError("directory index position or name length differs")
                    name = read(cursor + 13 + name_size)[cursor + 12 : cursor + 13 + name_size]
                    if (
                        name <= previous_name
                        or name in (b".", b"..")
                        or b"/" in name
                        or b"\0" in name
                    ):
                        raise ValueError("directory index names must be safe and strictly ordered")
                    directory_indexes.append((index, index_block, name))
                    previous_index, previous_name = index, name
                    cursor += 13 + name_size
            valid_parent = (
                parent == self.inode_count + 1
                if reference == self.root_reference
                else 1 <= parent <= self.inode_count
            )
            if not 3 <= size <= MAX_METADATA or not valid_parent:
                raise ValueError("invalid directory extent or parent")
            base.update(
                nlink=links,
                size=size - 3,
                start=start,
                offset=position,
                parent=parent,
                directory_indexes=tuple(directory_indexes),
            )
        elif kind in (2, 9):
            if kind == 2:
                start, fragment, position, size = struct.unpack_from("<IIII", read(32), 16)
                head, links = 32, 1
            else:
                start, size, sparse, links, fragment, position, xattr = struct.unpack_from(
                    "<QQQIIII", read(56), 16
                )
                if xattr != NO_FRAGMENT or sparse > size:
                    raise ValueError("unsupported regular inode xattr/sparse size")
                head = 56
            if size > MAX_FILE or (fragment != NO_FRAGMENT and fragment >= len(self.fragments)):
                raise ValueError("file size or fragment exceeds bound")
            count = (
                (size + self.block_size - 1) // self.block_size
                if fragment == NO_FRAGMENT
                else size // self.block_size
            )
            sizes = struct.unpack_from("<" + "I" * count, read(head + count * 4), head)
            if any(
                encoded & ~0x1FFFFFF or encoded & 0xFFFFFF > self.block_size for encoded in sizes
            ):
                raise ValueError("invalid regular data block size")
            base.update(
                nlink=links,
                size=size,
                start=start,
                fragment=fragment,
                offset=position,
                block_sizes=sizes,
            )
        elif kind in (3, 10):
            links, size = struct.unpack_from("<II", read(24), 16)
            if not 1 <= size <= 4096:
                raise ValueError("bounded symlink required")
            target = read(24 + size + (4 if kind == 10 else 0))[24 : 24 + size]
            if b"\0" in target or (
                kind == 10
                and struct.unpack_from("<I", read(28 + size), 24 + size)[0] != NO_FRAGMENT
            ):
                raise ValueError("unsupported symlink")
            base.update(nlink=links, size=size, target=target)
        else:
            links = struct.unpack_from("<I", read(20), 16)[0]
            device = struct.unpack_from("<I", read(24), 20)[0] if kind in (4, 5, 11, 12) else 0
            header = 24 if kind in (4, 5, 11, 12) else 20
            if kind > 7 and struct.unpack_from("<I", read(header + 4), header)[0] != NO_FRAGMENT:
                raise ValueError("unsupported special inode xattr")
            base.update(nlink=links, device=device)
        if not 1 <= base["nlink"] <= MAX_INODES:
            raise ValueError("invalid inode link count")
        result = Inode(**base)
        if self.lookup is not None and self.lookup[number - 1] != reference:
            raise ValueError("inode export table identity differs")
        self._inodes[reference], self._numbers[number] = result, reference
        return result

    def entries(self, inode: Inode) -> dict[str, Inode]:
        if inode.kind != 1:
            raise ValueError("directory inode required")
        if not inode.size:
            return {}
        raw = self._read_metadata(self.directory_frames, inode.start, inode.offset, inode.size)
        position, entries, groups = 0, {}, {}
        previous_name = b""
        while position < len(raw):
            group_position = position
            if position + 12 > len(raw):
                raise ValueError("truncated directory group")
            count, start, number = struct.unpack_from("<III", raw, position)
            position += 12
            if count > 255:
                raise ValueError("directory group exceeds bound")
            for entry_number in range(count + 1):
                if position + 8 > len(raw):
                    raise ValueError("truncated directory entry")
                offset, delta, kind, size = struct.unpack_from("<HhHH", raw, position)
                position += 8
                if size > 255 or position + size + 1 > len(raw):
                    raise ValueError("invalid directory name length")
                raw_name = raw[position : position + size + 1]
                if raw_name <= previous_name:
                    raise ValueError("directory names must be strictly ordered as raw bytes")
                previous_name = raw_name
                if entry_number == 0:
                    groups[group_position] = raw_name
                try:
                    name = raw_name.decode("utf-8")
                except UnicodeDecodeError as error:
                    raise ValueError("UTF-8 directory name required") from error
                position += size + 1
                if name in (".", "..") or any(c in name for c in "/\0") or name in entries:
                    raise ValueError("unsafe or duplicate directory name")
                child = self.inode((start << 16) | offset)
                if child.kind != kind or child.number != number + delta:
                    raise ValueError("directory/inode identity differs")
                entries[name] = child
                if len(entries) > MAX_INODES * 2:
                    raise ValueError("directory entry budget exceeded")
        for index, index_block, name in inode.directory_indexes:
            if groups.get(index) != name:
                raise ValueError("directory index must name its exact first group entry")
            block, offset = inode.start, inode.offset + index
            while block in self.directory_frames and offset >= len(self.directory_frames[block][0]):
                frame, following = self.directory_frames[block]
                offset -= len(frame)
                block = following
            if (
                block not in self.directory_frames
                or block != index_block
                or offset != (inode.offset + index) % 8192
            ):
                raise ValueError("directory index frame/offset differs from its linear position")
        return entries

    def find(self, path: str) -> Inode | None:
        if (
            not isinstance(path, str)
            or path.startswith("/")
            or any(part in ("", ".", "..") for part in path.split("/"))
        ):
            raise ValueError("canonical root-relative path required")
        current = self.inode(self.root_reference)
        for part in path.split("/"):
            if current.kind != 1:
                raise ValueError("directory traversal through non-directory refused")
            child = self.entries(current).get(part)
            if child is None:
                return None
            current = child
        return current

    def read_inode(self, inode: Inode, limit=MAX_FILE) -> bytes:
        if inode.kind != 2 or inode.size > limit:
            raise ValueError("bounded regular file required")
        output, cursor = bytearray(), inode.start
        for encoded in inode.block_sizes:
            expected = min(self.block_size, inode.size - len(output))
            size = encoded & 0xFFFFFF
            if not encoded:
                data = bytes(expected)
            else:
                packed = self._range(cursor, size, 96, self.inode_start)
                data = packed if encoded & 0x1000000 else self._decompress(packed, expected)
                cursor += size
            if len(data) != expected:
                raise ValueError("file data block length differs")
            output.extend(data)
        remaining = inode.size - len(output)
        if remaining:
            if inode.fragment == NO_FRAGMENT or remaining >= self.block_size:
                raise ValueError("file tail has no admitted fragment")
            fragment = self._fragment_cache.pop(inode.fragment, None)
            if fragment is None:
                start, encoded, _unused = self.fragments[inode.fragment]
                packed = self._range(start, encoded & 0xFFFFFF, 96, self.inode_start)
                fragment = (
                    packed if encoded & 0x1000000 else self._decompress(packed, self.block_size)
                )
            self._fragment_cache[inode.fragment] = fragment
            while len(self._fragment_cache) > 8:
                self._fragment_cache.popitem(last=False)
            if inode.offset + remaining > len(fragment):
                raise ValueError("file fragment slice exceeds decoded bytes")
            output.extend(fragment[inode.offset : inode.offset + remaining])
        elif inode.fragment != NO_FRAGMENT and inode.offset:
            raise ValueError("unexpected empty file fragment offset")
        return bytes(output)

    def read(self, path: str, limit=MAX_FILE) -> bytes:
        inode = self.find(path)
        if inode is None:
            raise ValueError("required file missing: " + path)
        return self.read_inode(inode, limit)

    def inventory(self) -> dict[str, dict]:
        result, directories, references, total = {}, set(), {}, 0
        pending = [("", self.inode(self.root_reference), None)]
        while pending:
            path, inode, parent = pending.pop()
            references[inode.number] = references.get(inode.number, 0) + 1
            record = {
                "kind": inode.kind,
                "mode": inode.mode,
                "uid": inode.uid,
                "gid": inode.gid,
                "inode": inode.number,
                "nlink": inode.nlink,
            }
            if inode.kind == 1:
                if inode.number in directories or (parent is not None and inode.parent != parent):
                    raise ValueError("directory cycle, alias or parent mismatch")
                directories.add(inode.number)
                entries = self.entries(inode)
                if inode.nlink != 2 + sum(child.kind == 1 for child in entries.values()):
                    raise ValueError("directory link count differs from child directories")
                if len(result) + len(pending) + len(entries) > MAX_INODES * 4:
                    raise ValueError("directory traversal budget exceeded")
                for name, child in entries.items():
                    full = path + "/" + name if path else name
                    if len(full) > 4096 or full.count("/") > 64:
                        raise ValueError("directory depth/path bound exceeded")
                    pending.append((full, child, inode.number))
            elif inode.kind == 2:
                total += inode.size
                if total > MAX_CONTENT:
                    raise ValueError("full-content decoding budget exceeded")
                content = self.read_inode(inode)
                record.update(bytes=len(content), sha256=hashlib.sha256(content).hexdigest())
            elif inode.kind == 3:
                record["target_hex"] = inode.target.hex()
            else:
                record["device"] = inode.device
            result[path] = record
        if len(self._inodes) != self.inode_count:
            raise ValueError("unreachable or missing inode in complete inventory")
        for inode in self._inodes.values():
            if inode.kind != 1 and references[inode.number] != inode.nlink:
                raise ValueError("inode link count differs from complete traversal")
        return result
