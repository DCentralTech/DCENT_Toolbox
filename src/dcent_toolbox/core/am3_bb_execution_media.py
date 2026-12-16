# SPDX-License-Identifier: GPL-3.0-only
"""Read-only inventory of the exact first-party BBCtrl development SD profile.

No producer imports, external tools, media writes, helper execution or device
contact. Payload pins identify the reviewed first-party generation; they are
not a publisher signature. Ext4 validation is explicitly limited to its header
and full partition digest, except the separately known exact empty-data image.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import uuid

from . import current_sd_copy as ordinary
from .native_sd_image import _open_regular, _regular

MIB = 1024**2
IMAGE_BYTES = 1024*MIB
BOOT_OFFSET = 512
DATA_OFFSET = 128*MIB
MAP_SHA256 = "41d44effdfdb4762dd24e5fde4f2c532cd7643ab13c3b4dda8cb7a4fe87fcfab"
EMPTY_DATA_SHA256 = "3cbb75211f792a6fe74415deac5135accdc6ab30aef9ac0ba21ff162defddecf"
EMPTY_DATA_UUID = "2c5049ce-819a-5eb4-aa8c-1b57502d0228"
PAYLOAD_PINS = {
    "dcent-raw-bootz-execution/devicetree.dtb": (55244, "1376f849cd43b789b07f541030b1cc2435f135059de188b20a7439829604ba0d"),
    "dcent-raw-bootz-execution/uImage": (4303264, "643ef2d09babaeff63f263029874334aef514da7b5a53e6f94ec0c1f54afad42"),
    "dcent-raw-bootz-execution/uramdisk.image.gz": (14802098, "02be5a5403dd1247b2a72ca0872495811839b18ec1c256b309e09fd86c2e7f7f"),
    "dcent-recovery/devicetree.dtb": (55244, "1376f849cd43b789b07f541030b1cc2435f135059de188b20a7439829604ba0d"),
    "dcent-recovery/uImage": (4303264, "643ef2d09babaeff63f263029874334aef514da7b5a53e6f94ec0c1f54afad42"),
    "dcent-recovery/uramdisk.image.gz": (14805476, "0308e2a3228957b31247b314dfc731acb7b944be940e697a9d737ce5c22060d5"),
    "uEnv.raw-bootz-execution.txt": (310, "626529d74932c67ea4a52706ad810d6307d830e4ac3285bb56403f471064ca28"),
}
SELECTOR_PINS = {
    "recovery": (345, "79c0a262e032106ec678625098e5fc05da0451ca8cdf4f40dfd02a115fb63e52"),
    "execution": (335, "f151a1a9fe282e9a6e8f613d21d4407f669c9aa6d4ee48a0909a75f5436dbcee"),
}
LIMITATIONS = {
    "release_authentication_verified": False, "physical_boot_validated": False,
    "physical_MMC_NAND_validated": False, "transport_credentials_verified": False,
    "native_install_authority": False, "persistent_install_ready": False,
    "device_contact": "none", "block_device_write": "none",
}


def _need(condition, message):
    if not condition:
        raise ValueError(message)


class _Region:
    def __init__(self, stream, offset, size):
        self.stream, self.offset, self.size = stream, offset, size

    def read(self, offset, count):
        _need(0 <= offset <= self.size and 0 <= count <= MIB and offset+count <= self.size,
              "bounded media read leaves its partition")
        self.stream.seek(self.offset+offset)
        body = self.stream.read(count)
        _need(len(body) == count, "development media is truncated")
        return body

    def blocks(self, offset=0, count=None):
        count = self.size-offset if count is None else count
        _need(0 <= offset <= self.size and 0 <= count <= self.size-offset, "invalid media range")
        while count:
            size = min(count, MIB)
            yield self.read(offset, size)
            offset, count = offset+size, count-size

    def digest(self, image_digest):
        digest = hashlib.sha256()
        for body in self.blocks():
            digest.update(body)
            image_digest.update(body)
        return digest.hexdigest()

    def zeros(self, offset, count):
        _need(all(not body.strip(b'\0') for body in self.blocks(offset, count)), "nonzero unclaimed FAT bytes")


class _Fat16:
    """Finite nested FAT16 inventory with checked LFN order and allocation closure."""
    def __init__(self, region, *, label=b'DCENTBBDEV ',
                 directories=frozenset({'dcent-recovery', 'dcent-raw-bootz-execution'}), file_limits=None):
        self.region = region
        self.label = label
        self.expected_directories = directories
        self.file_limits = file_limits
        boot = region.read(0, 512)
        bps, spc, reserved, fats, roots = struct.unpack_from('<HBHBH', boot, 11)
        sectors = struct.unpack_from('<H', boot, 19)[0] or struct.unpack_from('<I', boot, 32)[0]
        fat_sectors = struct.unpack_from('<H', boot, 22)[0]
        _need(bps == 512 and spc in (1,2,4,8,16,32,64,128) and 1 <= reserved <= 128
              and fats == 2 and 32 <= roots <= 4096 and fat_sectors
              and boot[43:54] == label and boot[54:62] == b'FAT16   '
              and boot[510:] == b'\x55\xaa', "Development FAT16 header differs")
        self.cluster_bytes = bps*spc
        self.fat_offset = reserved*bps
        self.root_offset = (reserved+fats*fat_sectors)*bps
        self.root_bytes = ((roots*32+bps-1)//bps)*bps
        self.data_offset = self.root_offset+self.root_bytes
        self.total_bytes = sectors*bps
        _need(self.data_offset < self.total_bytes <= region.size
              and region.size-self.total_bytes < 128*bps, "development FAT16 extent differs")
        self.clusters = (self.total_bytes-self.data_offset)//self.cluster_bytes
        _need(4085 <= self.clusters < 65525 and (self.clusters+2)*2 <= fat_sectors*bps <= MIB,
              "development FAT16 cluster geometry differs")
        self.fat = region.read(self.fat_offset, fat_sectors*bps)
        _need(self.fat == region.read(self.fat_offset+len(self.fat), len(self.fat)), "FAT copies disagree")
        _need(self.fat[:4] == bytes([boot[21],0xff,0xff,0xff]), "FAT reserved entries or clean flags differ")
        _need(not any(self.fat[(self.clusters+2)*2:]), "FAT entries leave bounded cluster space")
        region.zeros(512, self.fat_offset-512)
        self.used, self.files, self.directories = set(), {}, set()
        self.file_chains = {}

    def _cluster(self, cluster):
        return self.data_offset+(cluster-2)*self.cluster_bytes

    def _chain(self, start, bound):
        chain = []
        while True:
            _need(2 <= start < self.clusters+2 and start not in self.used, "FAT chain is outside, cyclic or aliased")
            _need(len(chain) < bound, "FAT chain exceeds its bounded file/directory")
            self.used.add(start)
            chain.append(start)
            following = struct.unpack_from('<H', self.fat, start*2)[0]
            if following >= 0xfff8:
                return chain
            _need(2 <= following < self.clusters+2, "FAT chain terminator is invalid")
            start = following

    @staticmethod
    def _checksum(raw):
        value = 0
        for byte in raw:
            value = (((value & 1) << 7)+(value >> 1)+byte) & 255
        return value

    def _directory(self, raw, prefix, own, parent, depth):
        _need(depth <= 1 and len(raw) <= 65536, "FAT directory depth/size differs")
        lfn, ordinal, checksum = [], 0, None
        names, aliases, dots, labels = set(), set(), {}, 0
        for offset in range(0, len(raw), 32):
            row = raw[offset:offset+32]
            _need(len(row) == 32, "short FAT directory row")
            if row[0] == 0:
                _need(not ordinal and not any(raw[offset:]), "unfinished LFN or hidden FAT entries")
                break
            _need(row[0] != 0xe5, "deleted entry outside fresh development media")
            if row[11] == 15:
                seq = row[0]
                _need(not seq & 0xa0 and row[12] == 0 and row[26:28] == b'\0\0', "invalid FAT LFN row")
                if seq & 0x40:
                    _need(not ordinal and not lfn and 1 <= seq & 31 <= 20, "invalid FAT LFN start")
                    ordinal, checksum = seq & 31, row[13]
                _need(ordinal > 0 and seq & 31 == ordinal and row[13] == checksum, "FAT LFN sequence differs")
                lfn.insert(0, row[1:11]+row[14:26]+row[28:32])
                ordinal -= 1
                continue
            _need(not ordinal and row[12] & ~0x18 == 0 and not struct.unpack_from('<H',row,20)[0], "FAT entry flags/high cluster differ")
            short = row[:11].upper()
            _need(short not in aliases and all(32 <= c < 127 for c in short), "FAT short-name aliases or encoding differ")
            aliases.add(short)
            long_name = bool(lfn)
            if lfn:
                _need(self._checksum(row[:11]) == checksum, "FAT LFN checksum differs")
                units = list(struct.unpack('<'+'H'*(len(lfn)*13), b''.join(lfn)))
                if 0 in units:
                    end = units.index(0)
                    _need(all(c == 0xffff for c in units[end+1:]), "FAT LFN padding differs")
                    units = units[:end]
                _need(units and len(units) <= 255 and all(32 <= c < 127 for c in units), "non-ASCII FAT development filename")
                name = ''.join(map(chr, units))
            else:
                try:
                    base, ext = row[:8].decode('ascii').rstrip(), row[8:11].decode('ascii').rstrip()
                except UnicodeDecodeError as error:
                    raise ValueError("non-ASCII FAT short filename") from error
                base = base.lower() if row[12] & 8 else base
                ext = ext.lower() if row[12] & 16 else ext
                name = base+('.'+ext if ext else '')
            lfn, checksum = [], None
            size, cluster = struct.unpack_from('<I', row, 28)[0], struct.unpack_from('<H', row, 26)[0]
            if row[11] == 8:
                _need(not long_name and not prefix and not size and not cluster and row[:11] == self.label, "unexpected FAT volume entry")
                labels += 1
                continue
            _need(name and '/' not in name and '\\' not in name and name.casefold() not in names, "FAT filename aliases or path separators")
            names.add(name.casefold())
            if name in ('.','..'):
                _need(not long_name and bool(prefix) and row[11] == 16 and not size and cluster == (own if name == '.' else parent), "FAT dot directory differs")
                dots[name] = cluster
                continue
            path = prefix+name
            if row[11] == 16:
                _need(not size and depth == 0, "unexpected FAT subdirectory")
                self.directories.add(path)
                chain = self._chain(cluster, 65536//self.cluster_bytes)
                content = b''.join(self.region.read(self._cluster(c),self.cluster_bytes) for c in chain)
                self._directory(content, path+'/', cluster, own, depth+1)
            else:
                limit = self.file_limits.get(path, 0) if self.file_limits is not None else 16*MIB
                max_files = len(self.file_limits) if self.file_limits is not None else 9
                _need(row[11] == 32 and 0 < size <= limit and len(self.files) < max_files, "unexpected FAT file type/count/size")
                chain = self._chain(cluster, (size+self.cluster_bytes-1)//self.cluster_bytes)
                _need(len(chain) == (size+self.cluster_bytes-1)//self.cluster_bytes, "short FAT file chain")
                digest, left = hashlib.sha256(), size
                for c in chain:
                    body = self.region.read(self._cluster(c), self.cluster_bytes)
                    count = min(left,self.cluster_bytes)
                    digest.update(body[:count])
                    _need(not any(body[count:]), "nonzero FAT file padding")
                    left -= count
                self.files[path] = (size,digest.hexdigest())
                if self.file_limits is not None:
                    self.file_chains[path] = chain
        _need(not lfn and not ordinal and (set(dots) == {'.','..'} if prefix else labels == 1), "incomplete FAT directory or volume label")

    def inventory(self):
        self._directory(self.region.read(self.root_offset,self.root_bytes),'',0,0,0)
        _need(self.directories == self.expected_directories, "development FAT directory inventory differs")
        run = None
        for cluster in range(2,self.clusters+2):
            allocated = struct.unpack_from('<H',self.fat,cluster*2)[0] != 0
            _need(allocated == (cluster in self.used), "unclaimed FAT allocation")
            if not allocated and run is None:
                run = cluster
            if allocated and run is not None:
                self.region.zeros(self._cluster(run),(cluster-run)*self.cluster_bytes)
                run = None
        if run is not None:
            self.region.zeros(self._cluster(run),(self.clusters+2-run)*self.cluster_bytes)
        end = self.data_offset+self.clusters*self.cluster_bytes
        self.region.zeros(end,self.region.size-end)
        return dict(self.files)


def read_exact_fat16_files(stream, *, offset, size, label, directories, file_limits):
    """Read the admitted files after validating the complete FAT inventory."""
    region = _Region(stream, offset, size)
    reader = _Fat16(region, label=label, directories=directories, file_limits=file_limits)
    _need(reader.total_bytes == size, "FAT16 filesystem does not fill the declared partition")
    inventory = reader.inventory()
    _need(inventory.keys() == file_limits.keys(), "exact FAT16 file inventory differs")
    return {
        path: b"".join(region.read(reader._cluster(cluster), reader.cluster_bytes)
                       for cluster in reader.file_chains[path])[:length]
        for path, (length, _) in inventory.items()
    }


def _boot_inventory(region):
    files = _Fat16(region).inventory()
    _need(files.get('uEnv.txt') in SELECTOR_PINS.values(), "development boot selector differs")
    selected = next(name for name,pin in SELECTOR_PINS.items() if pin == files['uEnv.txt'])
    expected = dict(PAYLOAD_PINS, **{'uEnv.txt':SELECTOR_PINS[selected]})
    if selected == 'execution':
        expected['uEnv.recovery.txt'] = SELECTOR_PINS['recovery']
    _need(files == expected, "development boot artifact inventory or content pins differ")
    return selected, {name:{'bytes':size,'sha256':digest} for name,(size,digest) in files.items()}


def _data_header(region):
    raw = region.read(1024,1024)
    blocks, block_log = struct.unpack_from('<I',raw,4)[0], struct.unpack_from('<I',raw,24)[0]
    compat, incompat, rocompat = struct.unpack_from('<III',raw,92)
    identity = uuid.UUID(bytes=raw[104:120])
    _need(struct.unpack_from('<H',raw,56)[0] == 0xef53 and struct.unpack_from('<H',raw,58)[0] == 1
          and block_log == 2 and blocks*4096 == region.size and identity.int
          and raw[120:136] == b'DCENTBBDEV'+bytes(6)
          and compat & ~0x103c == 0 and compat & 4 and incompat & ~0x242 == 0
          and incompat & 0x42 == 0x42 and rocompat & ~0x6b == 0
          and not any(raw[208:224]) and struct.unpack_from('<I',raw,232)[0] == 0,
          "development ext4 header geometry, label, clean state or features differ")
    return {'uuid':str(identity),'label':'DCENTBBDEV','block_bytes':4096,
            'header_geometry_and_clean_state_verified':True,'filesystem_consistency_verified':False}


def inspect_execution_media(image: Path, *, expected_sha256: str | None = None) -> dict:
    """Inspect ordinary file bytes; adjacent receipts never grant trust."""
    if expected_sha256 is not None:
        _need(bool(re.fullmatch('[0-9a-fA-F]{64}',expected_sha256)), "expected SHA256 must have 64 hex digits")
    image = Path(image).absolute()
    _need(image.resolve() == image, "direct canonical image path required")
    before = _regular(image,IMAGE_BYTES)
    _need(before.st_size == IMAGE_BYTES, "exact 1GiB BBCtrl development image required")
    with _open_regular(image,before) as stream:
        opened = os.fstat(stream.fileno())
        whole = _Region(stream,0,IMAGE_BYTES)
        mbr = whole.read(0,512)
        _need(not any(mbr[:446]) and not any(mbr[478:510]) and mbr[510:] == b'\x55\xaa', "development MBR inventory differs")
        for index,wanted in enumerate([(0x80,0x0c,1,DATA_OFFSET//512-1),(0,0x83,DATA_OFFSET//512,(IMAGE_BYTES-DATA_OFFSET)//512)]):
            row = struct.unpack_from('<B3sB3sII',mbr,446+index*16)
            _need((row[0],row[2],row[4],row[5]) == wanted, "development MBR partition extent differs")
        boot, data = _Region(stream,BOOT_OFFSET,DATA_OFFSET-BOOT_OFFSET), _Region(stream,DATA_OFFSET,IMAGE_BYTES-DATA_OFFSET)
        selected, files = _boot_inventory(boot)
        header = _data_header(data)
        # The admitted MBR and both adjacent partitions cover the entire image.
        image_digest = hashlib.sha256(mbr)
        fat_sha, data_sha = boot.digest(image_digest), data.digest(image_digest)
        full_sha = image_digest.hexdigest()
        if expected_sha256 is not None:
            _need(full_sha == expected_sha256.lower(), "development image SHA256 differs from the explicit expected digest")
        after = os.fstat(stream.fileno())
        fields = ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        _need(all(getattr(opened,k) == getattr(after,k) for k in fields)
              and os.path.samestat(after,image.lstat()) and image.lstat().st_size == after.st_size
              and image.lstat().st_mtime_ns == after.st_mtime_ns, "development image changed during inspection")
    exact_empty = data_sha == EMPTY_DATA_SHA256 and header['uuid'] == EMPTY_DATA_UUID
    return {'schema':'dcentos.bbctrl-development-media-inventory/v1',
            'state':'development_boot_inventory_verified','board_target':'am3-bb-s19jpro',
            'profile':'bbctrl-s19j-20210622','image_path':str(image),'image_bytes':IMAGE_BYTES,
            'image_sha256':full_sha,'explicit_expected_digest_verified':expected_sha256 is not None,
            'selected_boot_entry':selected,'fat_files':files,'fat_sha256':fat_sha,
            'data_partition':dict(header,bytes=data.size,sha256=data_sha,exact_known_empty_data=exact_empty),
            'source_map_sha256':MAP_SHA256,'first_party_payload_pins_verified':True,
            'authentication_scope':'packaged_reference_payload_pins_and_optional_operator_digest',
            'limitations':['Ext4 header and digest only; credentials and filesystem allocation/namespace not traversed.',
                           'CPU/packed-runtime/loop evidence uses a synthetic carrier, not physical AM335x MMC or transport.'],
            **LIMITATIONS}


def execution_copy_destination(path: Path, *, resume=False) -> Path:
    output = ordinary._canonical(path)
    if resume:
        _need(output.is_dir(), "Choose the existing BBCtrl output directory for resume")
    else:
        _need(output.parent.is_dir() and not output.exists(),
              "Choose a new BBCtrl output directory under an existing parent")
    return output


def copy_execution_media(image: Path, output: Path, *, resume=False,
                         expected_image_sha256=None) -> dict:
    """Publish an exact sparse copy of the reviewed BBCtrl development image."""
    return _copy_bbctrl_image(image, output, inspect_execution_media, IMAGE_BYTES, "bbctrl-development.img",
                              resume=resume, expected_image_sha256=expected_image_sha256)


def _copy_bbctrl_image(image, output, inspect, maximum, name, *, resume=False, expected_image_sha256=None):
    outcome = {"accepted": False, "output_created": False, "full_output_readback": False,
               "directory_fsync_completed": False, "parent_fsync_completed": False}
    try:
        ordinary._require_backend()
        digest = ordinary.validate_resume_pin(resume, expected_image_sha256)
        image = ordinary._canonical(image)
        output = execution_copy_destination(output, resume=resume)
        _need(image != output / name, "BBCtrl source must be separate from the output image")
        with ordinary._resources() as resources:
            source_directory = ordinary._Directory(image.parent)
            resources.append(source_directory)
            source = ordinary._File(source_directory, image.name, maximum)
            resources.append(source)
            inspected = inspect(image)
            _need(source.size == inspected['image_bytes'] and source.sha == inspected['image_sha256'],
                  "Verified BBCtrl image differs from the retained source")
            if resume:
                _need(source.sha == digest, "Verified BBCtrl image SHA-256 differs from the supplied pin")
            source.check()
            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            _need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                  "Choose an owned output parent without group or world write permission")
            parent.check()
            if not resume:
                os.mkdir(output.name, 0o700, dir_fd=parent.fd)
                outcome['output_created'] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            ordinary._lock_copy_directory(directory)
            published = {name}
            receipt_name = name + '.json'
            runtime_identity = inspected.get('runtime_media_receipt')
            receipt_bytes = None
            if runtime_identity is not None:
                receipt_bytes = ordinary._encoded(runtime_identity)
                published.add(receipt_name)
            existing = set(os.listdir(directory.fd))
            _need(existing <= published if resume else not existing,
                  "Unexpected files in the BBCtrl output directory")
            prefixes = {}
            if name in existing:
                prefixes[name] = ordinary._verified_existing_prefix(
                    directory, name, source.size, source.sha, source.chunks)
            if receipt_bytes is not None and receipt_name in existing:
                prefixes[receipt_name] = ordinary._verified_existing_prefix(
                    directory, receipt_name, len(receipt_bytes), hashlib.sha256(receipt_bytes).hexdigest(),
                    lambda start, stop: ordinary._bytes_chunks(receipt_bytes, start, stop))
            if resume:
                outcome.update(existing_output_reused=True, resume_image_sha256_verified=True,
                               retained_prefix_bytes={role: row.st_size for role, row in prefixes.items()})
            ordinary._complete_copy_file(directory, name, source.size, source.chunks,
                                         prefixes.get(name), sparse_resume=True)
            copied = ordinary._File(directory, name, maximum)
            resources.append(copied)
            _need(copied.size == source.size and copied.sha == source.sha,
                  "Complete BBCtrl output readback differs from its verified source")
            outcome['full_output_readback'] = True
            receipt = None
            if receipt_bytes is not None:
                ordinary._complete_copy_file(directory, receipt_name, len(receipt_bytes),
                                             lambda start=0: ordinary._bytes_chunks(receipt_bytes, start),
                                             prefixes.get(receipt_name))
                receipt = ordinary._File(directory, receipt_name, 65536)
                resources.append(receipt)
            if resume:
                ordinary._sync_resumed_files([copied, receipt] if receipt else [copied], prefixes)
            os.fsync(directory.fd)
            outcome['directory_fsync_completed'] = True
            os.fsync(parent.fd)
            outcome['parent_fsync_completed'] = True
            source.check()
            copied.check()
            if receipt is not None:
                _need(b''.join(receipt.chunks()) == receipt_bytes, "BBCtrl recovery identity receipt readback differs")
                receipt.check()
                outcome['runtime_receipt_synced_and_verified'] = True
            source._identity()
            _need(set(os.listdir(directory.fd)) == published, "BBCtrl output directory contains unexpected files")
        outcome['accepted'] = True
        result = {**inspected, 'output_directory': str(output), 'output_image': str(output / name),
                  'publication': outcome}
        if receipt is not None:
            result['output_media_receipt'] = str(output / receipt_name)
        return result
    except (OSError, ValueError, struct.error, subprocess.SubprocessError) as error:
        outcome['partial_output_preserved'] = outcome['output_created'] or outcome.get('existing_output_reused', False)
        raise ordinary.CopyError(str(error), outcome) from error


def register_inspect(modes):
    inspect = modes.add_parser('inspect', help='Inspect an ordinary BBCtrl development image')
    inspect.add_argument('--image', required=True, type=Path)
    inspect.add_argument('--expected-sha256')
    inspect.add_argument('--output', type=Path, help='New ordinary JSON evidence file')
    inspect.set_defaults(func=run_inspect)


def run_inspect(args):
    try:
        result = inspect_execution_media(args.image,expected_sha256=args.expected_sha256)
        body = (json.dumps(result,indent=2)+'\n').encode()
        if args.output:
            output = args.output.absolute()
            _need(output.resolve() == output, "direct evidence output path required")
            flags = os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0)
            with os.fdopen(os.open(output,flags,0o600),'wb') as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
        print(body.decode(),end='')
        return 0
    except (OSError,ValueError,struct.error) as error:
        print(json.dumps({'state':'refused','error':str(error),**LIMITATIONS},indent=2))
        return 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    register_inspect(parser.add_subparsers(dest='operation', required=True))
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    raise SystemExit(main())
