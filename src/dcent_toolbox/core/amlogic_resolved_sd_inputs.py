# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact AML source-object resolution and ordinary host staging, never media.

The existing exact stock parser owns stock admission; this component
adds only exact vendor ZIP profiles and content-addressed object joins.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import zipfile
from pathlib import Path

from dcent_toolbox.core import amlogic_stock_sd as stock
from dcent_toolbox.core.amlogic_sd_profiles import PROFILES as _PROFILES


class SourceError(ValueError):
    pass


_PROFILE = _PROFILES[0]  # Historical S19k fixture identity; public wrappers remain strict.
_FIELDS = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_gid',
           'st_nlink', 'st_mtime_ns', 'st_ctime_ns')
_LOADER = 'aml_sdc_burn.UBOOT.ENC'
_MANIFEST = 'dcent-resolved-inputs.json'


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _identity(value):
    return {k: getattr(value, k) for k in _FIELDS}


def _read_exact(path, count, expected):
    path = Path(path)
    first = path.lstat()
    if (not stat.S_ISREG(first.st_mode) or first.st_nlink != 1
            or getattr(first, 'st_file_attributes', 0) & 0x400 or first.st_size != count):
        raise SourceError('exact singly-linked regular source required')
    flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, 'rb') as source:
        opened = os.fstat(source.fileno())
        if _identity(opened) != _identity(first):
            raise SourceError('opened source identity differs before read')
        raw = source.read(count+1)
        after = os.fstat(source.fileno())
    if not _identity(first) == _identity(opened) == _identity(after) == _identity(path.lstat()):
        raise SourceError('source identity changed')
    digest = _sha(raw)
    if len(raw) != count or (expected is not None and digest != expected):
        raise SourceError('source size/SHA256 mismatch')
    return raw, {'path': str(path), 'sha256': digest, **_identity(first)}


def _read_stock_loader(source, profile):
    """Bind full source metadata around the existing stock loader accessor."""
    _, pin = _read_exact(source, profile.stock_archive_bytes, profile.stock_archive_sha256)
    body = stock.read_verified_stock_loader(Path(source))
    if (type(body) is not bytes
            or len(body) != profile.loader_bytes or _sha(body) != profile.loader_sha256):
        raise SourceError('canonical stock loader identity mismatch')
    if _identity(Path(source).lstat()) != {k: pin[k] for k in _FIELDS}:
        raise SourceError('stock source changed across canonical admission')
    return body, pin


def _resolve(vendor_source, stock_source, *, required_profile=None):
    size = Path(vendor_source).lstat().st_size
    candidates = tuple(p for p in _PROFILES if p.archive_bytes == size)
    if not candidates:
        raise SourceError('unknown exact source archive size')
    raw, vendor_pin = _read_exact(vendor_source, size, None)
    matches = tuple(p for p in candidates if p.archive_sha256 == vendor_pin['sha256'])
    if len(matches) != 1:
        raise SourceError('unique exact source archive identity required')
    profile = matches[0]
    if required_profile is not None and profile.profile_id != required_profile:
        raise SourceError('this legacy API requires the S19k source profile')
    bodies = {}
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            infos = archive.infolist()
            if len(infos) != 5 or {i.filename for i in infos} != {m[0] for m in profile.members}:
                raise SourceError('exact five-member namespace required')
            expected = {name: (size, digest) for name, size, digest in profile.members}
            for item in infos:
                size, digest = expected[item.filename]
                mode = item.external_attr >> 16
                if (item.is_dir() or item.flag_bits & 1 or item.file_size != size
                        or stat.S_IFMT(mode) not in (0, stat.S_IFREG)):
                    raise SourceError('member type/size differs')
                with archive.open(item) as member:
                    body = member.read(size+1)
                if len(body) != size or _sha(body) != digest:
                    raise SourceError('member body differs')
                bodies[item.filename] = body
    except (zipfile.BadZipFile, RuntimeError) as error:
        raise SourceError('vendor ZIP integrity failed') from error
    pointer = (b'version https://git-lfs.github.com/spec/v1\n'
               + b'oid sha256:' + profile.loader_sha256.encode('ascii')
               + b'\nsize ' + str(profile.loader_bytes).encode('ascii') + b'\n')
    if bodies[_LOADER] != pointer:
        raise SourceError('exact content-addressed pointer required')
    loader, stock_pin = _read_stock_loader(stock_source, profile)
    bodies[_LOADER] = loader
    if _identity(Path(vendor_source).lstat()) != {k: vendor_pin[k] for k in _FIELDS}:
        raise SourceError('vendor source changed')
    plan = {'schema': profile.schema,
        'source_package_label': profile.label,
        'vendor_source': vendor_pin, 'stock_loader_source': stock_pin,
        'source_bundle_contains_loader': False, 'referenced_loader_resolved': True,
        'host_input_set_complete': True, 'custom_payload_verified': False,
        'physical_board_identity_proven': False, 'bootable_card_produced': False,
        'external_media_write_authorized': False, 'vendor_execution_authorized': False,
        'mining_admission': False, 'network_contact': 'none', 'device_contact': 'none',
        'card_layout': None, 'source_archives_unchanged': True,
        'original_pointer_sha256': _sha(pointer),
        'resolved_loader_sha256': profile.loader_sha256,
        'output_members': [{'name': name, 'bytes': len(bodies[name]), 'sha256': _sha(bodies[name]),
                            'resolved_pointer_object': name == _LOADER}
                           for name, _, _ in profile.members]}
    if profile.profile_id != 's19k-aml-v1.2.6':
        plan['source_profile_id'] = profile.profile_id
    return plan, bodies


def plan_s19k_aml_sd_sources(vendor_source, stock_source):
    """Resolve only the historical S19k profile; produces no files."""
    return _plan_profiled_sd_sources(vendor_source, stock_source, required_profile='s19k-aml-v1.2.6')


def _plan_profiled_sd_sources(vendor_source, stock_source, *, required_profile=None):
    return {**_resolve(vendor_source, stock_source, required_profile=required_profile)[0], 'state': 'resolved-host-input-plan',
            'output_created': False, 'independent_readback_complete': False}


def _posix_publication_available():
    return (os.name == 'posix' and all(hasattr(os, name) for name in ('O_DIRECTORY', 'O_NOFOLLOW'))
            and os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd)


def _named_directory(path, fd, expected):
    if not _identity(os.fstat(fd)) == _identity(path.lstat()) == expected:
        raise SourceError('held/named directory metadata changed')


def _write_new(directory_fd, name, body, owner):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory_fd)
    try:
        os.fchmod(fd, 0o600)
        opened = os.fstat(fd)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or (opened.st_uid, opened.st_gid) != owner):
            raise SourceError('ordinary private output file required')
        view = memoryview(body)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise SourceError('short output write')
            view = view[count:]
        os.fsync(fd)
        final = os.fstat(fd)
        if (final.st_size != len(body) or final.st_nlink != 1
                or stat.S_IMODE(final.st_mode) != 0o600
                or (final.st_uid, final.st_gid) != owner
                or _identity(final) != _identity(os.stat(name, dir_fd=directory_fd, follow_symlinks=False))):
            raise SourceError('output file identity changed')
        return _identity(final)
    finally:
        os.close(fd)


def prepare_s19k_aml_sd_inputs(vendor_source, stock_source, output, *, confirmed=False):
    """Stage only the historical S19k profile; independent readback is separate."""
    return _prepare_profiled_sd_inputs(vendor_source, stock_source, output, confirmed=confirmed,
                                       required_profile='s19k-aml-v1.2.6')


def _prepare_profiled_sd_inputs(vendor_source, stock_source, output, *, confirmed=False,
                                 required_profile=None):
    """Create synced ordinary POSIX host files; independent readback is separate.

    Directory/parent syncing is a publication step, not a generic guarantee for
    every storage stack or a hostile ancestor namespace. No media path exists.
    """
    if type(confirmed) is not bool:
        raise SourceError('confirmed must be a boolean')
    plan, bodies = _resolve(vendor_source, stock_source, required_profile=required_profile)
    if not confirmed:
        return {**plan, 'state': 'resolved-host-input-plan', 'output_created': False,
                'independent_readback_complete': False}
    if not _posix_publication_available():
        raise SourceError('ordinary materialization currently requires POSIX directory descriptors; plan remains available')
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise SourceError('fresh output directory required')
    for parent in (output.parent, *output.parent.parents):
        item = parent.lstat()
        if not stat.S_ISDIR(item.st_mode) or getattr(item, 'st_file_attributes', 0) & 0x400:
            raise SourceError('ordinary unlinked directory parents required')
    resolved_parent = output.parent.resolve(strict=True)
    if resolved_parent == Path('/dev') or Path('/dev') in resolved_parent.parents:
        raise SourceError('device namespace output refused')
    parent_fd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    directory_fd = None
    try:
        _named_directory(output.parent, parent_fd, _identity(output.parent.lstat()))
        os.mkdir(output.name, mode=0o700, dir_fd=parent_fd)
        parent_after_create = _identity(os.fstat(parent_fd))
        directory_fd = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                               dir_fd=parent_fd)
        os.fchmod(directory_fd, 0o700)
        initial = os.fstat(directory_fd)
        owner = (os.geteuid(), os.getegid())
        if (not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700
                or (initial.st_uid, initial.st_gid) != owner
                or _identity(initial) != _identity(output.lstat())):
            raise SourceError('private output directory identity differs')
        held_files = {name: _write_new(directory_fd, name, body, owner) for name, body in bodies.items()}
        for row in (plan['vendor_source'], plan['stock_loader_source']):
            if _identity(Path(row['path']).lstat()) != {k: row[k] for k in _FIELDS}:
                raise SourceError('source changed before publication')
        result = {**plan, 'state': 'host-inputs-staged-pending-independent-readback',
                  'output_created': True, 'independent_readback_complete': False}
        raw_manifest = (json.dumps(result, indent=2) + '\n').encode('utf-8')
        held_files[_MANIFEST] = _write_new(directory_fd, _MANIFEST, raw_manifest, owner)
        final_directory = _identity(os.fstat(directory_fd))
        if set(os.listdir(directory_fd)) != set(held_files):
            raise SourceError('output namespace changed')
        for name, expected in held_files.items():
            if _identity(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != expected:
                raise SourceError('final named file changed')
        _named_directory(output, directory_fd, final_directory)
        _named_directory(output.parent, parent_fd, parent_after_create)
        os.fsync(directory_fd)
        os.fsync(parent_fd)
        _named_directory(output, directory_fd, final_directory)
        _named_directory(output.parent, parent_fd, parent_after_create)
        for name, expected in held_files.items():
            if _identity(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != expected:
                raise SourceError('named file changed during directory publication sync')
        for row in (plan['vendor_source'], plan['stock_loader_source']):
            if _identity(Path(row['path']).lstat()) != {k: row[k] for k in _FIELDS}:
                raise SourceError('source changed after directory publication sync')
        return result
    finally:
        if directory_fd is not None:
            os.close(directory_fd)
        os.close(parent_fd)
