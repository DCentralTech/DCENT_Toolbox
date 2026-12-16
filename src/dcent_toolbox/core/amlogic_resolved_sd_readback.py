# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Independent ordinary-file readback; no producer or stock parser imports.

Each admitted profile names an independently verified public source ZIP and
complete stock ZIP. Shared loader bytes alone never select another profile.
This reader verifies staging provenance and bodies, never boot/install authority.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import zipfile
from pathlib import Path

from dcent_toolbox.core.amlogic_sd_profiles import PROFILES as _PROFILES

FIELDS = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_gid',
          'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
LOADER = 'aml_sdc_burn.UBOOT.ENC'
MANIFEST = 'dcent-resolved-inputs.json'


class ReadbackError(ValueError):
    pass


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _meta(info):
    return {name: getattr(info, name) for name in FIELDS}


def _read(path, limit, *, root_fd=None, owner=None):
    """Bounded ordinary file read, held FD and final named identity joined."""
    path = Path(path)
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_size > limit or before.st_size < 1):
        raise ReadbackError('ordinary single-link bounded file required')
    if owner is not None and (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) != (*owner, 0o600):
        raise ReadbackError('staged file mode/owner differs')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path.name if root_fd is not None else path, flags, dir_fd=root_fd)
    try:
        opened = os.fstat(fd)
        if _meta(opened) != _meta(before):
            raise ReadbackError('opened identity differs')
        chunks, remaining = [], limit + 1
        while remaining:
            body = os.read(fd, min(remaining, 1024 * 1024))
            if not body:
                break
            chunks.append(body)
            remaining -= len(body)
        raw = b''.join(chunks)
        if len(raw) != before.st_size or len(raw) > limit:
            raise ReadbackError('file extent changed')
        if not _meta(before) == _meta(os.fstat(fd)) == _meta(path.lstat()):
            raise ReadbackError('file metadata changed')
        return raw, {'path': str(path), 'sha256': _sha(raw), **_meta(before)}
    finally:
        os.close(fd)


def _member(archive, name, size, digest):
    matches = [info for info in archive.infolist() if info.filename == name]
    if len(matches) != 1:
        raise ReadbackError('unique source member required')
    info = matches[0]
    if (info.is_dir() or info.flag_bits & 1 or info.file_size != size
            or stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG)):
        raise ReadbackError('source member metadata differs')
    with archive.open(info) as handle:
        raw = handle.read(size + 1)
    if len(raw) != size or _sha(raw) != digest:
        raise ReadbackError('source member body differs')
    return raw


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReadbackError('duplicate JSON key')
        result[key] = value
    return result


def read_prepared_inputs(output, vendor_source, stock_source):
    """Return separate readback result; never rewrite manifest or source files.

    POSIX host readback: uses dir_fd/O_NOFOLLOW, with parent/named joins.
    Metadata checks are not a general hostile-parent atomic publication claim.
    """
    output, vendor_source, stock_source = map(Path, (output, vendor_source, stock_source))
    if (os.name != 'posix' or not all(hasattr(os, name) for name in ('O_DIRECTORY', 'O_NOFOLLOW'))
            or os.open not in os.supports_dir_fd):
        raise ReadbackError('output readback currently requires POSIX directory descriptors')
    for parent in (output, *output.parents):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise ReadbackError('ordinary directory route required')
    initial = output.lstat()
    if (stat.S_IMODE(initial.st_mode) != 0o700
            or (initial.st_uid, initial.st_gid) != (os.geteuid(), os.getegid())):
        raise ReadbackError('private directory owner/mode differs')
    root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if _meta(os.fstat(root_fd)) != _meta(initial):
            raise ReadbackError('directory opened identity differs')
        size = vendor_source.lstat().st_size
        candidates = tuple(p for p in _PROFILES if p.archive_bytes == size)
        if not candidates:
            raise ReadbackError('unknown exact source archive size')
        vendor, vendor_pin = _read(vendor_source, size)
        matches = tuple(p for p in candidates if (len(vendor), _sha(vendor)) ==
                        (p.archive_bytes, p.archive_sha256))
        if len(matches) != 1:
            raise ReadbackError('unique exact source archive identity required')
        profile = matches[0]
        expected_names = {name for name, _, _ in profile.members} | {MANIFEST}
        if set(os.listdir(root_fd)) != expected_names:
            raise ReadbackError('exact staged namespace required')
        stock, stock_pin = _read(stock_source, profile.stock_archive_bytes)
        if (len(stock), _sha(stock)) != (profile.stock_archive_bytes, profile.stock_archive_sha256):
            raise ReadbackError('exact stock source archive identity required')
        expected = {}
        with zipfile.ZipFile(io.BytesIO(vendor)) as archive:
            if len(archive.infolist()) != 5 or {i.filename for i in archive.infolist()} != expected_names - {MANIFEST}:
                raise ReadbackError('exact source namespace required')
            for name, size, digest in profile.members:
                expected[name] = _member(archive, name, size, digest)
        pointer = (b'version https://git-lfs.github.com/spec/v1\noid sha256:'
                   + profile.loader_sha256.encode('ascii') + b'\nsize '
                   + str(profile.loader_bytes).encode('ascii') + b'\n')
        if expected[LOADER] != pointer:
            raise ReadbackError('source pointer differs')
        with zipfile.ZipFile(io.BytesIO(stock)) as archive:
            expected[LOADER] = _member(archive, profile.stock_member,
                                       profile.loader_bytes, profile.loader_sha256)
        rows = []
        held = []
        for name, _, _ in profile.members:
            raw, row = _read(output / name, len(expected[name]), root_fd=root_fd,
                             owner=(initial.st_uid, initial.st_gid))
            if raw != expected[name]:
                raise ReadbackError('entire output body differs')
            held.append(row)
            rows.append({'name': name, 'bytes': len(raw), 'sha256': _sha(raw),
                         'resolved_pointer_object': name == LOADER})
        raw, manifest_pin = _read(output / MANIFEST, 96 * 1024, root_fd=root_fd,
                                  owner=(initial.st_uid, initial.st_gid))
        actual = json.loads(raw, object_pairs_hook=_pairs,
                            parse_constant=lambda value: (_ for _ in ()).throw(ReadbackError('nonfinite JSON')))
        wanted = {'schema': profile.schema,
                  'source_package_label': profile.label,
                  'vendor_source': vendor_pin, 'stock_loader_source': stock_pin,
                  'source_bundle_contains_loader': False, 'referenced_loader_resolved': True,
                  'host_input_set_complete': True, 'custom_payload_verified': False,
                  'physical_board_identity_proven': False, 'bootable_card_produced': False,
                  'external_media_write_authorized': False, 'vendor_execution_authorized': False,
                  'mining_admission': False, 'network_contact': 'none', 'device_contact': 'none',
                  'card_layout': None, 'source_archives_unchanged': True,
                  'original_pointer_sha256': _sha(pointer), 'resolved_loader_sha256': profile.loader_sha256,
                  'output_members': rows, 'state': 'host-inputs-staged-pending-independent-readback',
                  'output_created': True, 'independent_readback_complete': False}
        if profile.profile_id != 's19k-aml-v1.2.6':
            wanted['source_profile_id'] = profile.profile_id
        # JSON serialization distinguishes bool/int recursively; Python == does not.
        if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(wanted, sort_keys=True):
            raise ReadbackError('exact typed manifest/provenance differs')
        for row in [vendor_pin, stock_pin, *held, manifest_pin]:
            if _meta(Path(row['path']).lstat()) != {key: row[key] for key in FIELDS}:
                raise ReadbackError('final named file metadata changed')
        if (set(os.listdir(root_fd)) != expected_names
                or not _meta(initial) == _meta(os.fstat(root_fd)) == _meta(output.lstat())):
            raise ReadbackError('final directory namespace/metadata changed')
        return {'status': 'exact-five-ordinary-host-inputs-independently-read-back',
                'output_members': rows, 'source_pins': [vendor_pin, stock_pin],
                'staged_pins': [*held, manifest_pin], 'directory': _meta(initial),
                'independent_readback_complete': True, 'bootable_card_produced': False,
                'external_media_write_authorized': False, 'vendor_execution_authorized': False,
                'custom_payload_verified': False, 'mining_admission': False}
    finally:
        os.close(root_fd)
