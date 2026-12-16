# SPDX-License-Identifier: GPL-3.0-only
"""Bounded retained-data reader for the native SD 64MiB ext4 format.

This is separate from the byte-exact pristine reader. It follows the complete
allocated namespace, extents, hardlinks and allocation counters, without host
path resolution or execution. It preserves free-space/journal history as bytes.
Supported: one fixed group, initialized/sparse/unwritten extent files, ordinary
directories and symlinks. External xattrs, indexed directories, special files,
dirty/recovery-required filesystems and other geometries are refused.

Format references: kernel.org/doc/html/latest/filesystems/ext4/
{inodes,ifork,journal,directory}.html. A zero journal start alone is not a clean
filesystem proof; clean state, no needs-recovery flag and allocation/namespace
consistency are checked together. This reader does not replay or repair data.
"""

from __future__ import annotations

import hashlib
import struct
import uuid

BLOCK = 4096
BLOCKS = 16384
INODES = 4096
IMAGE_BYTES = BLOCK * BLOCKS


class RetainedNativeData:
    def __init__(self, raw: bytes, expected_uuid: str):
        if type(raw) is not bytes or len(raw) != IMAGE_BYTES:
            raise ValueError("complete immutable 64MiB retained data required")
        identity = uuid.UUID(expected_uuid)
        if str(identity) != expected_uuid or identity.int == 0:
            raise ValueError("canonical retained data UUID required")
        self.raw = raw
        sb = raw[1024:2048]
        fields = {0:("I",INODES), 4:("I",BLOCKS), 20:("I",0), 24:("I",2),
                  28:("I",2), 32:("I",32768), 36:("I",32768), 40:("I",INODES),
                  56:("H",0xEF53), 58:("H",1), 72:("I",0), 76:("I",1),
                  84:("I",11), 88:("H",256), 92:("I",4), 96:("I",0x42),
                  100:("I",0x43), 224:("I",8), 228:("I",0), 232:("I",0)}
        if any(struct.unpack_from('<' + kind, sb, offset)[0] != value for offset,(kind,value) in fields.items()):
            raise ValueError("retained ext4 geometry/features/clean state differ")
        if sb[104:120] != identity.bytes or sb[120:136] != b"DCENT_SD_DATA\0\0\0" or any(sb[208:224]):
            raise ValueError("retained data identity or external journal differs")
        if struct.unpack_from('<III', raw, BLOCK) != (2,3,4):
            raise ValueError("retained data metadata locations differ")
        bitmap, imap = raw[2*BLOCK:3*BLOCK], raw[3*BLOCK:4*BLOCK]
        if bitmap[BLOCKS//8:] != b'\xff' * (BLOCK-BLOCKS//8) or imap[INODES//8:] != b'\xff' * (BLOCK-INODES//8):
            raise ValueError("retained allocation bitmap padding differs")
        self.allocated_blocks = {n for n in range(BLOCKS) if bitmap[n//8] & (1 << (n%8))}
        self.allocated_inodes = {n for n in range(1,INODES+1) if imap[(n-1)//8] & (1 << ((n-1)%8))}
        self.used = {n: 'metadata' for n in range(260)}
        if not set(self.used) <= self.allocated_blocks or not set(range(1,12)) <= self.allocated_inodes:
            raise ValueError("retained reserved metadata/inodes unallocated")
        if (BLOCKS-len(self.allocated_blocks), INODES-len(self.allocated_inodes)) != struct.unpack_from('<II', sb,12):
            raise ValueError("retained superblock allocation counters differ")
        free_blocks, free_inodes, self.directory_count = struct.unpack_from('<HHH',raw,BLOCK+12)
        if (free_blocks,free_inodes) != (BLOCKS-len(self.allocated_blocks), INODES-len(self.allocated_inodes)):
            raise ValueError("retained group allocation counters differ")
        self.identity = expected_uuid
        self.cache = {}

    def inode(self, number):
        if number not in self.allocated_inodes:
            raise ValueError("retained directory references unallocated inode")
        start = 4*BLOCK+(number-1)*256
        return self.raw[start:start+256]

    def claim(self, block, owner):
        if block not in self.allocated_blocks or block in self.used:
            raise ValueError("retained data block is invalid, unallocated or shared")
        self.used[block] = owner
        return self.raw[block*BLOCK:(block+1)*BLOCK]

    def content(self, number):
        if number in self.cache:
            return self.cache[number]
        inode = self.inode(number)
        mode, uid = struct.unpack_from('<HH',inode)
        gid, links = struct.unpack_from('<HH',inode,24)
        size = struct.unpack_from('<I',inode,4)[0] | (struct.unpack_from('<I',inode,108)[0] << 32)
        flags = struct.unpack_from('<I',inode,32)[0]
        kind = mode & 0xF000
        if kind not in (0x4000,0x8000,0xA000) or not links or size > IMAGE_BYTES or struct.unpack_from('<I',inode,20)[0]:
            raise ValueError("retained ordinary live inode required")
        if struct.unpack_from('<I',inode,104)[0] or struct.unpack_from('<H',inode,118)[0]:
            raise ValueError("retained external xattrs require a separate reader")
        if flags & ~(0x80000 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x4000 | 0x10000 | 0x20000):
            raise ValueError("unsupported retained inode flags")
        sectors = struct.unpack_from('<I',inode,28)[0] | (struct.unpack_from('<H',inode,116)[0] << 32)
        owned_before = len(self.used)
        if kind == 0xA000 and size < 60 and not flags & 0x80000:
            content = inode[40:40+size]
            if sectors or not content or b'\0' in content:
                raise ValueError("retained inline symlink differs")
        else:
            if not flags & 0x80000:
                raise ValueError("retained extent-form inode required")
            extents = []

            def walk(node, depth=None, root=False):
                magic, count, maximum, level, _generation = struct.unpack_from('<HHHHI',node)
                bound = 4 if root else (BLOCK-12)//12
                if magic != 0xF30A or not 0 <= count <= maximum <= bound or maximum == 0 or level > 5 or (depth is not None and level != depth):
                    raise ValueError("retained extent tree header differs")
                previous = -1
                first = None
                for index in range(count):
                    at = 12 + index*12
                    logical = struct.unpack_from('<I',node,at)[0]
                    if logical <= previous:
                        raise ValueError("retained extent indexes are not ordered")
                    previous = logical
                    if first is None:
                        first = logical
                    if level:
                        _logical, low, high, unused = struct.unpack_from('<IIHH',node,at)
                        if high or unused:
                            raise ValueError("retained extent index leaves bounded device")
                        child = self.claim(low, (number,'extent'))
                        if walk(child, level-1) != logical:
                            raise ValueError("retained extent child index differs")
                    else:
                        _logical, length, high, low = struct.unpack_from('<IHHI',node,at)
                        unwritten = length > 32768
                        count_blocks = length-32768 if unwritten else length
                        if high or not count_blocks or low+count_blocks > BLOCKS:
                            raise ValueError("retained extent leaves bounded device")
                        extents.append((logical,count_blocks,low,unwritten))
                return first

            walk(inode[40:100], root=True)
            content = bytearray(size)
            end = 0
            for logical, count, start, unwritten in extents:
                if logical < end or logical+count > (size+BLOCK-1)//BLOCK:
                    raise ValueError("retained extent overlaps or leaves file")
                if kind == 0x4000 and (logical != end or unwritten):
                    raise ValueError("retained directory cannot be sparse or unwritten")
                for delta in range(count):
                    data = self.claim(start+delta, (number,'data'))
                    offset = (logical+delta)*BLOCK
                    length = min(BLOCK,size-offset)
                    if not unwritten:
                        content[offset:offset+length] = data[:length]
                end = logical+count
            if kind == 0x4000 and end*BLOCK != size:
                raise ValueError("retained directory allocation is incomplete")
            content = bytes(content)
            if sectors != (len(self.used)-owned_before)*8:
                raise ValueError("retained inode sector count differs from owned extents")
        uid |= struct.unpack_from('<H',inode,120)[0] << 16
        gid |= struct.unpack_from('<H',inode,122)[0] << 16
        result = {'kind': kind, 'mode': mode & 0xFFF, 'uid': uid, 'gid': gid,
                  'nlink': links, 'bytes': size, 'sha256': hashlib.sha256(content).hexdigest()}
        self.cache[number] = (result,content)
        return result,content

    def entries(self, number):
        row, raw = self.content(number)
        if row['kind'] != 0x4000 or not len(raw) or len(raw) % BLOCK:
            raise ValueError("retained whole-block directory required")
        result = {}
        for block_start in range(0,len(raw),BLOCK):
            position = block_start
            while position < block_start+BLOCK:
                inode, length, size, kind = struct.unpack_from('<IHBB',raw,position)
                if length < 8 or length % 4 or position+length > block_start+BLOCK or size > length-8:
                    raise ValueError("retained directory entry extent differs")
                if inode:
                    name = raw[position+8:position+8+size]
                    if not name or b'/' in name or b'\0' in name or name in result or kind not in (1,2,7):
                        raise ValueError("retained directory name/type differs")
                    result[name] = (inode,kind)
                position += length
        return result

    def _reserved_inodes(self):
        for number in set(range(1,11))-{2,8}:
            inode = self.inode(number)
            if any(inode[:8]) or any(inode[20:128]):
                raise ValueError("retained reserved inode contains unexpected allocation")

    def _summary(self, number):
        return self.content(number)[0]

    def inspect(self):
        journal, contents = self.content(8)
        if journal['kind'] != 0x8000 or journal['bytes'] != 4*1024*1024 or journal['nlink'] != 1:
            raise ValueError("retained internal journal identity differs")
        if struct.unpack_from('>II',contents) != (0xC03B3998,4) or struct.unpack_from('>III',contents,12) != (BLOCK,1024,1):
            raise ValueError("retained JBD2 geometry differs")
        journal_features = struct.unpack_from('>III',contents,36)
        if struct.unpack_from('>II',contents,28) != (0,0) or journal_features not in ((0,0,0),(0,1,0)) or contents[48:64] != uuid.UUID(self.identity).bytes or struct.unpack_from('>I',contents,64)[0] != 1:
            raise ValueError("retained journal state/features/identity differ")
        self._reserved_inodes()
        queue = [(b'',2,2)]
        directories, references, inventory = set(), {}, {}
        while queue:
            path, number, parent = queue.pop()
            if len(path) > 4096 or path.count(b'/') > 64 or len(inventory) >= 32768:
                raise ValueError("retained namespace traversal bound exceeded")
            row = self._summary(number)
            references[number] = references.get(number,0)+1
            inventory[path.hex()] = {'inode': number, **row}
            if row['kind'] != 0x4000:
                continue
            if number in directories:
                raise ValueError("retained directory alias or cycle")
            directories.add(number)
            entries = self.entries(number)
            if entries.pop(b'.',None) != (number,2) or entries.pop(b'..',None) != (parent,2):
                raise ValueError("retained directory parent/self identity differs")
            child_dirs = 0
            for name,(child,kind) in entries.items():
                observed = self._summary(child)
                if {0x4000:2,0x8000:1,0xA000:7}[observed['kind']] != kind or child == 8:
                    raise ValueError("retained directory inode type differs")
                child_dirs += kind == 2
                queue.append((path+b'/'+name if path else name,child,number))
            if row['nlink'] != 2+child_dirs:
                raise ValueError("retained directory link count differs")
        if len(directories) != self.directory_count:
            raise ValueError("retained allocated directory count differs")
        if set(references) | set(range(1,11)) != self.allocated_inodes:
            raise ValueError("retained allocated inode is unreachable")
        for number,count in references.items():
            row = self._summary(number)
            if row['kind'] != 0x4000 and row['nlink'] != count:
                raise ValueError("retained hardlink count differs")
        if set(self.used) != self.allocated_blocks:
            raise ValueError("retained allocated block lacks one complete owner")
        return {'schema': 'dcentos.retained_native_sd_data.v1', 'bytes': len(self.raw),
                'sha256': hashlib.sha256(self.raw).hexdigest(), 'uuid': self.identity,
                'entries': len(inventory), 'allocated_inodes': len(self.allocated_inodes),
                'allocated_blocks': len(self.allocated_blocks), 'inventory': inventory,
                'namespace_and_allocations_verified': True, 'filesystem_repair_performed': False,
                'physical_snapshot_consistency_witness': False, 'device_io': False}


def inspect_retained_native_sd_data(raw: bytes, *, expected_uuid: str) -> dict:
    return RetainedNativeData(raw, expected_uuid).inspect()
