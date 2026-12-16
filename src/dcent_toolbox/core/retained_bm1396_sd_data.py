# SPDX-License-Identifier: GPL-3.0-only
"""Exact one-group BM1396 retained ext4 data; no repair, file or device I/O.

The extent, namespace, journal and full allocation proof is shared with the
native reader. This distinct constructor owns BM1396's 16384-inode geometry,
reserved GDT/resize inode, and label. No source metadata selects a profile.
"""
from __future__ import annotations

import hashlib
import struct
import uuid

from .retained_native_sd_data import BLOCK, BLOCKS, IMAGE_BYTES, RetainedNativeData

INODES = 16384
TABLE = 37


def _descriptor_crc(raw, identity):
    # ext4 RO_COMPAT_GDT_CSUM without64bit/metadata_csum: CRC16(~0,
    # UUID + little-endian group0 + the32-byte descriptor excluding checksum).
    crc = 0xffff
    for octet in identity + bytes(4) + raw[:30]:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0xa001 if crc & 1 else 0)
    return crc


class RetainedBm1396Data(RetainedNativeData):
    # Trusted decoder subclasses own exact labels; input bytes never select one.
    FORMAT_LABEL = b'DCENT_BM1396_DT\0'
    FORMAT_NAME = 'BM1396'

    def __init__(self, raw: bytes, expected_uuid: str):
        if type(raw) is not bytes or len(raw) != IMAGE_BYTES:
            raise ValueError(f"complete immutable 64MiB {self.FORMAT_NAME} data required")
        identity = uuid.UUID(expected_uuid)
        if str(identity) != expected_uuid or not identity.int:
            raise ValueError(f"canonical {self.FORMAT_NAME} data UUID required")
        sb = raw[1024:2048]
        fields = {0:("I",INODES), 4:("I",BLOCKS), 8:("I",819), 20:("I",0),
                  24:("I",2), 28:("I",2), 32:("I",32768), 36:("I",32768),
                  40:("I",INODES), 56:("H",0xef53), 58:("H",1), 72:("I",0),
                  76:("I",1), 84:("I",11), 88:("H",256), 92:("I",0x3c),
                  96:("I",0x242), 100:("I",0x73), 206:("H",3),
                  224:("I",8), 228:("I",0), 232:("I",0)}
        if any(struct.unpack_from('<'+kind,sb,offset)[0] != value
               for offset,(kind,value) in fields.items()):
            raise ValueError(f"{self.FORMAT_NAME} retained geometry/features/clean state differ")
        if (sb[104:120] != identity.bytes or sb[120:136] != self.FORMAT_LABEL
                or any(sb[208:224]) or struct.unpack_from('<III',raw,BLOCK) != (5,21,TABLE)):
            raise ValueError(f"{self.FORMAT_NAME} retained identity or metadata placement differs")
        descriptor = raw[BLOCK:BLOCK+32]
        if (struct.unpack_from('<H',descriptor,18)[0] != 4 or any(descriptor[20:28])
                or _descriptor_crc(descriptor,identity.bytes) != struct.unpack_from('<H',descriptor,30)[0]):
            raise ValueError(f"{self.FORMAT_NAME} initialized group descriptor checksum/flags differ")
        bitmap, imap = raw[5*BLOCK:6*BLOCK], raw[21*BLOCK:22*BLOCK]
        if (bitmap[BLOCKS//8:] != b'\xff'*(BLOCK-BLOCKS//8)
                or imap[INODES//8:] != b'\xff'*(BLOCK-INODES//8)):
            raise ValueError(f"{self.FORMAT_NAME} allocation bitmap padding differs")
        self.raw = raw
        self.allocated_blocks = {n for n in range(BLOCKS) if bitmap[n//8] & (1 << (n%8))}
        self.allocated_inodes = {n for n in range(1,INODES+1) if imap[(n-1)//8] & (1 << ((n-1)%8))}
        unused = struct.unpack_from('<H',descriptor,28)[0]
        if unused > INODES or any(n > INODES-unused for n in self.allocated_inodes):
            raise ValueError(f"{self.FORMAT_NAME} unused inode-table boundary disagrees with allocations")
        # GDT reserve2..4 belongs to resize inode7, checked separately below.
        self.used = {n:self.FORMAT_NAME+' metadata' for n in {*range(6),21,*range(TABLE,TABLE+1024)}}
        if not set(self.used) <= self.allocated_blocks or not set(range(1,12)) <= self.allocated_inodes:
            raise ValueError(f"{self.FORMAT_NAME} reserved metadata/inodes unallocated")
        counts = (BLOCKS-len(self.allocated_blocks),INODES-len(self.allocated_inodes))
        self.directory_count = struct.unpack_from('<H',raw,BLOCK+16)[0]
        if counts != struct.unpack_from('<II',sb,12) or counts != struct.unpack_from('<HH',raw,BLOCK+12):
            raise ValueError(f"{self.FORMAT_NAME} allocation counters differ")
        self.identity = expected_uuid
        self.cache = {}
        self._streams = {}

    def inode(self, number):
        if number not in self.allocated_inodes:
            raise ValueError(f"{self.FORMAT_NAME} directory references unallocated inode")
        start = TABLE*BLOCK+(number-1)*256
        return self.raw[start:start+256]

    def _reserved_inodes(self):
        for number in set(range(1,11))-{2,7,8}:
            inode = self.inode(number)
            if any(inode[:8]) or any(inode[20:128]):
                raise ValueError(f"{self.FORMAT_NAME} reserved inode contains unexpected allocation")
        inode = self.inode(7)
        pointers = struct.unpack_from('<15I',inode,40)
        if (struct.unpack_from('<HHI',inode) != (0o100600,0,4243456)
                or struct.unpack_from('<HHII',inode,24) != (0,1,32,0)
                # resize_inode's sparse logical size is 2^32 + 4243456;
                # only four physical blocks are owned by its reserved tree.
                or inode[104:124] != struct.pack('<5I',0,1,0,0,0) or not pointers[13]
                or any(value for index,value in enumerate(pointers) if index != 13)):
            raise ValueError(f"{self.FORMAT_NAME} resize inode geometry differs")
        indirect = self.claim(pointers[13], self.FORMAT_NAME+' resize double-indirect')
        expected = bytearray(BLOCK)
        struct.pack_into('<III',expected,4,2,3,4)
        if indirect != bytes(expected) or any(self.raw[2*BLOCK:5*BLOCK]):
            raise ValueError(f"{self.FORMAT_NAME} bounded resize/GDT tree differs")

    def _chunks(self, number):
        size, extents, inline = self._streams[number]
        if inline is not None:
            yield inline
            return
        position = 0
        zero = bytes(BLOCK)
        for logical, count, start, unwritten in extents:
            while position < logical*BLOCK:
                length = min(BLOCK,size-position)
                yield zero[:length]
                position += length
            for delta in range(count):
                length = min(BLOCK,size-position)
                if unwritten:
                    yield zero[:length]
                else:
                    at = (start+delta)*BLOCK
                    yield memoryview(self.raw)[at:at+length]
                position += length
        while position < size:
            length = min(BLOCK,size-position)
            yield zero[:length]
            position += length

    def content(self, number):
        """Materialize one explicitly requested body, never cache sparse bodies."""
        row = self._summary(number)
        return row, b''.join(self._chunks(number))

    def _summary(self, number):
        """Hash a bounded logical stream; allocation ownership is proved once."""
        if number in self.cache:
            return self.cache[number][0]
        inode = self.inode(number)
        mode, uid = struct.unpack_from('<HH',inode)
        gid, links = struct.unpack_from('<HH',inode,24)
        size = struct.unpack_from('<I',inode,4)[0] | (struct.unpack_from('<I',inode,108)[0] << 32)
        flags = struct.unpack_from('<I',inode,32)[0]
        kind = mode & 0xf000
        if (kind not in (0x4000,0x8000,0xa000) or not links or size > IMAGE_BYTES
                or struct.unpack_from('<I',inode,20)[0]):
            raise ValueError('retained ordinary live inode required')
        if struct.unpack_from('<I',inode,104)[0] or struct.unpack_from('<H',inode,118)[0]:
            raise ValueError('retained external xattrs require a separate reader')
        if flags & ~(0x80000 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80 | 0x4000 | 0x10000 | 0x20000):
            raise ValueError('unsupported retained inode flags')
        sectors = struct.unpack_from('<I',inode,28)[0] | (struct.unpack_from('<H',inode,116)[0] << 32)
        owned_before = len(self.used)
        extents, inline = [], None
        if kind == 0xa000 and size < 60 and not flags & 0x80000:
            inline = inode[40:40+size]
            if sectors or not inline or b'\0' in inline:
                raise ValueError('retained inline symlink differs')
        else:
            if not flags & 0x80000:
                raise ValueError('retained extent-form inode required')

            def walk(node, depth=None, root=False):
                magic, count, maximum, level, _ = struct.unpack_from('<HHHHI',node)
                bound = 4 if root else (BLOCK-12)//12
                if (magic != 0xf30a or not 0 <= count <= maximum <= bound or not maximum
                        or level > 5 or (depth is not None and level != depth)):
                    raise ValueError('retained extent tree header differs')
                previous, first = -1, None
                for index in range(count):
                    at = 12+index*12
                    logical = struct.unpack_from('<I',node,at)[0]
                    if logical <= previous:
                        raise ValueError('retained extent indexes are not ordered')
                    previous = logical
                    if first is None:
                        first = logical
                    if level:
                        _, low, high, unused = struct.unpack_from('<IIHH',node,at)
                        if high or unused:
                            raise ValueError('retained extent index leaves bounded device')
                        child = self.claim(low,(number,'extent'))
                        if walk(child,level-1) != logical:
                            raise ValueError('retained extent child index differs')
                    else:
                        _, length, high, low = struct.unpack_from('<IHHI',node,at)
                        unwritten = length > 32768
                        blocks = length-32768 if unwritten else length
                        if high or not blocks or low+blocks > BLOCKS:
                            raise ValueError('retained extent leaves bounded device')
                        extents.append((logical,blocks,low,unwritten))
                return first

            walk(inode[40:100],root=True)
            end = 0
            for logical,count,start,unwritten in extents:
                if logical < end or logical+count > (size+BLOCK-1)//BLOCK:
                    raise ValueError('retained extent overlaps or leaves file')
                if kind == 0x4000 and (logical != end or unwritten):
                    raise ValueError('retained directory cannot be sparse or unwritten')
                for delta in range(count):
                    self.claim(start+delta,(number,'data'))
                end = logical+count
            if kind == 0x4000 and end*BLOCK != size:
                raise ValueError('retained directory allocation is incomplete')
            if sectors != (len(self.used)-owned_before)*8:
                raise ValueError('retained inode sector count differs from owned extents')
        self._streams[number] = (size,tuple(extents),inline)
        digest = hashlib.sha256()
        for chunk in self._chunks(number):
            digest.update(chunk)
        row = {'kind':kind,'mode':mode & 0xfff,
               'uid':uid | (struct.unpack_from('<H',inode,120)[0] << 16),
               'gid':gid | (struct.unpack_from('<H',inode,122)[0] << 16),
               'nlink':links,'bytes':size,'sha256':digest.hexdigest()}
        self.cache[number] = (row,None)
        return row
