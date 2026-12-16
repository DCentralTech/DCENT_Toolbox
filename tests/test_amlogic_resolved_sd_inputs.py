# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Authored source pairs only; no held firmware, device or command execution."""
import argparse
import dataclasses
import hashlib
import io
import json
import os
import stat
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import amlogic_resolved_sd_inputs as api
from dcent_toolbox.core import amlogic_resolved_sd_readback as reader
from dcent_toolbox.core import amlogic_stock_sd as stock
from dcent_toolbox.core import am3aml_install as surface
from dcent_toolbox.cli.commands import recovery as cli


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def zipped(bodies):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        for name, body in bodies.items():
            item = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            item.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(item, body)
    return stream.getvalue()


@pytest.fixture
def sources(tmp_path, monkeypatch):
    loader = b'FIRSTPARTY INERT LOADER FIXTURE'
    pointer = (b'version https://git-lfs.github.com/spec/v1\noid sha256:' + sha(loader).encode()
               + b'\nsize ' + str(len(loader)).encode() + b'\n')
    bodies = {'aml_autoscript': b'INERT AUTHORED TEXT', 'aml_boot_package.enc': b'opaque A',
              'aml_sdc_burn.ini': b'inert INI', 'aml_sdc_burn.UBOOT.ENC': pointer,
              'aml_upgrade_package_enc.img': b'opaque B'}
    vendor, donor = tmp_path / 'vendor.zip', tmp_path / 'stock.zip'
    vendor.write_bytes(zipped(bodies))
    donor.write_bytes(zipped({'downgrade/aml_sdc_burn.UBOOT.ENC': loader}))
    profile = dataclasses.replace(api._PROFILE, archive_bytes=vendor.stat().st_size,
        archive_sha256=sha(vendor.read_bytes()), stock_archive_bytes=donor.stat().st_size,
        stock_archive_sha256=sha(donor.read_bytes()), loader_bytes=len(loader), loader_sha256=sha(loader),
        members=tuple((name, len(body), sha(body)) for name, body in bodies.items()))
    monkeypatch.setattr(api, '_PROFILES', (profile,))
    monkeypatch.setattr(reader, '_PROFILES', (profile,))
    calls = []
    def admitted(path):
        calls.append(Path(path))
        return loader
    monkeypatch.setattr(stock, 'read_verified_stock_loader', admitted)
    return vendor, donor, tmp_path / 'output', bodies, loader, calls


def prepare(sources):
    vendor, donor, output, *_ = sources
    return api.prepare_s19k_aml_sd_inputs(vendor, donor, output, confirmed=True)


POSIX = pytest.mark.skipif(os.name != 'posix', reason='POSIX descriptor publication/readback contract')


def test_portable_plan_has_no_output_or_authority(sources, monkeypatch):
    vendor, donor, output, _, _, calls = sources
    monkeypatch.setattr(api, '_posix_publication_available', lambda: False)
    result = api.prepare_s19k_aml_sd_inputs(vendor, donor, output)
    assert not output.exists() and result['host_input_set_complete']
    assert not result['source_bundle_contains_loader'] and result['card_layout'] is None
    for flag in ('output_created', 'independent_readback_complete', 'custom_payload_verified',
                 'physical_board_identity_proven', 'bootable_card_produced',
                 'external_media_write_authorized', 'vendor_execution_authorized', 'mining_admission'):
        assert result[flag] is False
    assert calls == [donor]
    with pytest.raises(api.SourceError, match='POSIX'):
        prepare(sources)
    assert not output.exists()


def test_stock_default_surface_delegation_unchanged(tmp_path, monkeypatch):
    source, output = tmp_path / 'stock', tmp_path / 'output'
    calls = []
    monkeypatch.setattr(stock, 'analyze_amlogic_stock_sd', lambda path: calls.append(('analyze', path)) or {'stock': True})
    monkeypatch.setattr(stock, 'materialize_amlogic_stock_sd',
                        lambda path, dest, **kw: calls.append(('prepare', path, dest, kw)) or {'stock': True})
    monkeypatch.setattr(api, 'plan_s19k_aml_sd_sources', lambda *_a: pytest.fail('new branch reached'))
    assert surface.prepare_vendor_sd_recovery(source) == {'stock': True}
    assert surface.prepare_vendor_sd_recovery(source, output, confirmed=True) == {'stock': True}
    assert calls == [('analyze', source), ('prepare', source, output, {'confirmed': True})]


def test_explicit_vendor_surface_selects_two_source_api(sources):
    vendor, donor, output, *_ = sources
    result = surface.prepare_vendor_sd_recovery(donor, output, vendor_source=vendor)
    assert result['referenced_loader_resolved'] and not output.exists()


def test_stock_loader_accessor_reuses_whole_existing_admission(tmp_path, monkeypatch):
    body = b'inert loader'
    calls = []
    monkeypatch.setattr(stock, '_admit', lambda path: calls.append(path) or ({'admitted': True}, {api._LOADER: body}))
    source = tmp_path / 'stock.zip'
    assert stock.read_verified_stock_loader(source) == body and calls == [source]


@POSIX
def test_synced_full_five_files_then_separate_readback(sources, monkeypatch):
    vendor, donor, output, bodies, loader, _ = sources
    real_sync = os.fsync
    synced = []
    def sync(fd):
        info = os.fstat(fd)
        synced.append((stat.S_IFMT(info.st_mode), info.st_ino))
        return real_sync(fd)
    monkeypatch.setattr(api.os, 'fsync', sync)
    result = prepare(sources)
    assert result['independent_readback_complete'] is False
    assert [kind for kind, _ in synced] == [stat.S_IFREG] * 6 + [stat.S_IFDIR] * 2
    assert [inode for _, inode in synced[-2:]] == [output.stat().st_ino, output.parent.stat().st_ino]
    assert set(p.name for p in output.iterdir()) == set(bodies) | {api._MANIFEST}
    for name, original in bodies.items():
        assert (output / name).read_bytes() == (loader if name == api._LOADER else original)
        assert stat.S_IMODE((output / name).stat().st_mode) == 0o600
    manifest = (output / api._MANIFEST).read_bytes()
    monkeypatch.setattr(stock, 'read_verified_stock_loader', lambda *_: pytest.fail('producer dependency used by reader'))
    checked = reader.read_prepared_inputs(output, vendor, donor)
    assert checked['independent_readback_complete'] and len(checked['output_members']) == 5
    assert (output / api._MANIFEST).read_bytes() == manifest
    assert stat.S_IMODE(output.stat().st_mode) == 0o700


@POSIX
def test_exclusive_nofollow_file_flags(sources, monkeypatch):
    real_open = os.open
    calls = []
    def opened(path, flags, *args, **kwargs):
        calls.append((path, flags, kwargs.get('dir_fd')))
        return real_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(api.os, 'open', opened)
    monkeypatch.setattr(api, '_posix_publication_available', lambda: True)
    prepare(sources)
    file_calls = [row for row in calls if row[0] in {*sources[3], api._MANIFEST}]
    assert len(file_calls) == 6
    for _, flags, directory in file_calls:
        assert directory is not None
        assert flags & os.O_EXCL and flags & os.O_NOFOLLOW and flags & os.O_CREAT


@POSIX
def test_existing_output_and_linked_parent_are_not_overwritten(sources):
    vendor, donor, output, *_ = sources
    output.mkdir()
    (output / 'retain').write_bytes(b'unchanged')
    with pytest.raises(api.SourceError, match='fresh'):
        prepare(sources)
    assert (output / 'retain').read_bytes() == b'unchanged'
    alias = output.parent / 'alias'
    alias.symlink_to(output, target_is_directory=True)
    with pytest.raises(api.SourceError, match='parents'):
        api.prepare_s19k_aml_sd_inputs(vendor, donor, alias / 'child', confirmed=True)
    assert not (output / 'child').exists()


@POSIX
@pytest.mark.parametrize('fault', ['write', 'zero-write', 'file-sync'])
def test_output_io_failure_retains_partial_without_success(sources, monkeypatch, fault):
    if fault == 'write':
        def failed(*_args):
            raise OSError('authored write fault')
        monkeypatch.setattr(api.os, 'write', failed)
    elif fault == 'zero-write':
        monkeypatch.setattr(api.os, 'write', lambda *_: 0)
    else:
        def failed(*_args):
            raise OSError('authored file sync fault')
        monkeypatch.setattr(api.os, 'fsync', failed)
    with pytest.raises((OSError, api.SourceError)):
        prepare(sources)
    assert sources[2].is_dir() and not (sources[2] / api._MANIFEST).exists()


@POSIX
@pytest.mark.parametrize('fault', ['named-file', 'named-directory', 'parent-metadata', 'source-after-sync', 'dir-sync'])
def test_publication_fault_never_returns_success(sources, monkeypatch, fault):
    vendor, _, output, *_ = sources
    real_sync = os.fsync
    regular, changed = 0, False
    def sync(fd):
        nonlocal regular, changed
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode):
            regular += 1
        if not changed and ((fault == 'named-file' and regular == 6)
                            or (fault != 'named-file' and stat.S_ISDIR(info.st_mode))):
            changed = True
            if fault == 'named-file':
                target = output / 'aml_autoscript'
                replacement = output.parent / 'replacement'
                replacement.write_bytes(target.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(target)
            elif fault == 'named-directory':
                output.rename(output.parent / 'moved-output')
                output.mkdir(mode=0o700)
            elif fault == 'parent-metadata':
                output.parent.chmod(0o750)
                output.parent.chmod(0o700)
            elif fault == 'source-after-sync':
                vendor.write_bytes(vendor.read_bytes())
            elif fault == 'dir-sync':
                raise OSError('authored directory sync fault')
        return real_sync(fd)
    monkeypatch.setattr(api.os, 'fsync', sync)
    with pytest.raises((OSError, api.SourceError)):
        prepare(sources)
    assert changed


def test_unknown_profile_or_nonboolean_confirmation_never_materializes(sources):
    vendor, donor, output, *_ = sources
    with pytest.raises(api.SourceError, match='boolean'):
        api.prepare_s19k_aml_sd_inputs(vendor, donor, output, confirmed='false')
    vendor.write_bytes(b'unknown archive')
    with pytest.raises(api.SourceError):
        api.plan_s19k_aml_sd_sources(vendor, donor)
    assert not output.exists()


@POSIX
@pytest.mark.parametrize('fault', ['body', 'extra', 'duplicate-json', 'typed-bool', 'claimed-success'])
def test_independent_reader_rejects_corrupt_body_namespace_or_claims(sources, fault):
    vendor, donor, output, *_ = sources
    prepare(sources)
    manifest = output / api._MANIFEST
    if fault == 'body':
        target = output / 'aml_autoscript'
        target.write_bytes(b'X' + target.read_bytes()[1:])
    elif fault == 'extra':
        (output / 'unexpected').write_bytes(b'extra')
    elif fault == 'duplicate-json':
        manifest.write_bytes(manifest.read_bytes()[:-2] + b',"schema":"duplicate"}\n')
    else:
        data = json.loads(manifest.read_text())
        if fault == 'typed-bool':
            data['output_members'][3]['resolved_pointer_object'] = 1
        else:
            data['independent_readback_complete'] = True
        manifest.write_text(json.dumps(data))
    with pytest.raises(reader.ReadbackError):
        reader.read_prepared_inputs(output, vendor, donor)


def parser():
    top = argparse.ArgumentParser()
    cli.register(top.add_subparsers(dest='command'))
    return top


def test_cli_execute_readback_exclusion_and_stock_default(tmp_path, monkeypatch, capsys):
    top = parser()
    with pytest.raises(SystemExit) as error:
        top.parse_args(['recovery', 'amlogic-vendor', '--source', 'stock.zip', '--execute', '--readback'])
    assert error.value.code == 2
    calls = []
    monkeypatch.setattr(surface, 'prepare_vendor_sd_recovery', lambda *a, **kw: calls.append((a, kw)) or {'stock': True})
    args = top.parse_args(['recovery', 'amlogic-vendor', '--source', str(tmp_path / 'stock')])
    assert args.func(args) == 0
    assert json.loads(capsys.readouterr().out) == {'stock': True}
    assert calls == [((tmp_path / 'stock', None), {'confirmed': False, 'vendor_source': None})]


@pytest.mark.parametrize('two_sources', [False, True])
def test_cli_execute_requires_output_before_source_resolution(tmp_path, monkeypatch, capsys, two_sources):
    calls = []
    def resolve(*args, **kwargs):
        calls.append((args, kwargs))
        return {'state': 'resolved-host-input-plan', 'output_created': False}
    monkeypatch.setattr(surface, 'prepare_vendor_sd_recovery', resolve)
    argv = ['recovery', 'amlogic-vendor', '--source', str(tmp_path / 'stock.zip'), '--execute']
    if two_sources:
        argv.extend(['--vendor-source', str(tmp_path / 'vendor.zip')])
    args = parser().parse_args(argv)
    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert result == {'state': 'refused', 'error': '--execute requires --output'}
    assert not calls and not list(tmp_path.iterdir())


def test_cli_readback_is_separate_and_requires_same_pair_output(tmp_path, monkeypatch, capsys):
    top = parser()
    monkeypatch.setattr(surface, 'prepare_vendor_sd_recovery', lambda *_a, **_kw: pytest.fail('producer used'))
    args = top.parse_args(['recovery', 'amlogic-vendor', '--source', 'stock', '--readback'])
    assert args.func(args) == 2 and json.loads(capsys.readouterr().out)['state'] == 'refused'
    calls = []
    monkeypatch.setattr(reader, 'read_prepared_inputs', lambda *a: calls.append(a) or {'checked': True})
    args = top.parse_args(['recovery', 'amlogic-vendor', '--source', 'stock', '--vendor-source', 'vendor',
                          '--output', str(tmp_path / 'existing'), '--readback'])
    assert args.func(args) == 0 and json.loads(capsys.readouterr().out) == {'checked': True}
    assert calls == [(tmp_path / 'existing', Path('vendor'), Path('stock'))]
    assert not (tmp_path / 'existing').exists()


def test_registry_records_real_host_authority_and_remains_non_dispatching():
    from dcent_toolbox.core.recovery_interface_registry import (
        ImplementationState, RecoveryInterfaceKind, find_recovery_interface,
    )
    row = find_recovery_interface('am3-aml-vendor-sd-recovery.prepare')
    assert row.kind is RecoveryInterfaceKind.HOST_MATERIALIZER
    assert row.implementation_state is ImplementationState.IMPLEMENTED
    assert row.host_regular_file_write and row.requires_explicit_execute
    assert not row.device_contact and not row.external_media_write and not row.registry_dispatch_authorized
    checked = find_recovery_interface('amlogic-resolved-sd.readback')
    assert checked.kind is RecoveryInterfaceKind.FORMAT_ANALYZER and not checked.host_regular_file_write


@POSIX
def test_swapped_open_identity_is_refused_before_any_payload_read(tmp_path, monkeypatch):
    expected, swapped = tmp_path / 'expected', tmp_path / 'swapped'
    expected.write_bytes(b'ordinary A')
    swapped.write_bytes(b'ordinary B')
    real_open = os.open
    opened = []
    reads = []
    def open_swapped(_path, flags):
        fd = real_open(swapped, flags)
        opened.append(fd)
        return fd
    class NoRead:
        def __init__(self, fd, _mode):
            self.fd = fd
        def __enter__(self):
            return self
        def __exit__(self, *_args):
            os.close(self.fd)
        def fileno(self):
            return self.fd
        def read(self, _count):
            reads.append(True)
            raise AssertionError('payload was read before opened identity admission')
    with monkeypatch.context() as scoped:
        scoped.setattr(api.os, 'open', open_swapped)
        scoped.setattr(api.os, 'fdopen', NoRead)
        with pytest.raises(api.SourceError, match='before read'):
            api._read_exact(expected, 10, api._sha(b'ordinary A'))
        assert not reads and len(opened) == 1
        with pytest.raises(OSError):
            os.fstat(opened[0])


@POSIX
def test_final_file_owner_must_still_equal_declared_private_owner(tmp_path, monkeypatch):
    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    real_fstat, real_stat = os.fstat, os.stat
    counts = {}
    owner = (os.geteuid(), os.getegid())
    def changed(info):
        values = {key: getattr(info, key) for key in api._FIELDS}
        values['st_uid'] += 1
        return SimpleNamespace(**values)
    def fstat(fd):
        info = real_fstat(fd)
        if stat.S_ISREG(info.st_mode):
            counts[fd] = counts.get(fd, 0) + 1
            if counts[fd] > 1:
                return changed(info)
        return info
    def named(path, *args, **kwargs):
        info = real_stat(path, *args, **kwargs)
        return changed(info) if kwargs.get('dir_fd') == directory else info
    monkeypatch.setattr(api.os, 'fstat', fstat)
    monkeypatch.setattr(api.os, 'stat', named)
    try:
        with pytest.raises(api.SourceError, match='identity changed'):
            api._write_new(directory, 'new', b'authored body', owner)
    finally:
        os.close(directory)


@POSIX
def test_file_mutation_during_directory_sync_is_refused(sources, monkeypatch):
    output = sources[2]
    real_sync = os.fsync
    changed = False
    def sync(fd):
        nonlocal changed
        info = os.fstat(fd)
        result = real_sync(fd)
        if not changed and stat.S_ISDIR(info.st_mode) and info.st_ino == output.stat().st_ino:
            changed = True
            before = api._identity(output.stat())
            path = output / 'aml_autoscript'
            path.write_bytes(b'X' + path.read_bytes()[1:])
            assert api._identity(output.stat()) == before
        return result
    monkeypatch.setattr(api.os, 'fsync', sync)
    with pytest.raises(api.SourceError, match='file changed during directory'):
        prepare(sources)
    assert changed
