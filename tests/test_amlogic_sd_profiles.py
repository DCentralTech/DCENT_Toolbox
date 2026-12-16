# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Small authored archives only; archive labels never imply board qualification."""
import argparse
import dataclasses
import hashlib
import io
import json
import os
import stat
import sys
import zipfile
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import recovery as cli
from dcent_toolbox.core import am3aml_install as surface
from dcent_toolbox.core import amlogic_resolved_sd_inputs as producer
from dcent_toolbox.core import amlogic_resolved_sd_readback as reader
from dcent_toolbox.core import amlogic_sd_profiles as policy
from dcent_toolbox.core import amlogic_stock_sd as stock


NEW_IDS = ('s19jpro', 's19jpro-a', 's19j-plus', 's19j-xp', 's19xp',
           's21', 's21pro', 's21plus', 's21xp', 't21')


def sha(body):
    return hashlib.sha256(body).hexdigest()


def zipped(bodies):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive:
        for name, body in bodies.items():
            info = zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0))
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(info, body)
    return stream.getvalue()


@pytest.fixture
def pairs(tmp_path, monkeypatch):
    loader = b'FIRSTPARTY LOADER DATA ONLY'
    pointer = (b'version https://git-lfs.github.com/spec/v1\noid sha256:'
               + sha(loader).encode('ascii') + b'\nsize '
               + str(len(loader)).encode('ascii') + b'\n')
    donor = tmp_path / 'ordinary-donor.zip'
    donor.write_bytes(zipped({'downgrade/aml_sdc_burn.UBOOT.ENC': loader}))
    profiles, vendors, bodies_by_id = [], {}, {}
    for index, original in enumerate(policy.PROFILES):
        bodies = {'aml_autoscript': b'INERT AUTHORED SCRIPT DATA',
                  'aml_boot_package.enc': ('inert payload %02d' % index).encode('ascii'),
                  'aml_sdc_burn.ini': b'INERT INI', 'aml_sdc_burn.UBOOT.ENC': pointer,
                  'aml_upgrade_package_enc.img': b'INERT UPGRADE DATA'}
        # All eleven fixtures have equal ZIP lengths but different whole hashes.
        vendor = tmp_path / ('untrusted-name-%02d.zip' % index)
        vendor.write_bytes(zipped(bodies))
        profiles.append(dataclasses.replace(original,
            archive_bytes=vendor.stat().st_size, archive_sha256=sha(vendor.read_bytes()),
            stock_archive_bytes=donor.stat().st_size, stock_archive_sha256=sha(donor.read_bytes()),
            loader_bytes=len(loader), loader_sha256=sha(loader),
            members=tuple((name, len(body), sha(body)) for name, body in bodies.items())))
        vendors[original.profile_id] = vendor
        bodies_by_id[original.profile_id] = {**bodies, 'aml_sdc_burn.UBOOT.ENC': loader}
    assert len({p.archive_bytes for p in profiles}) == 1
    monkeypatch.setattr(producer, '_PROFILES', tuple(profiles))
    monkeypatch.setattr(reader, '_PROFILES', tuple(profiles))
    monkeypatch.setattr(stock, 'read_verified_stock_loader', lambda _path: loader)
    return tuple(profiles), vendors, donor, bodies_by_id, tmp_path


def stage(pairs, profile_id='s21-aml-v1.2.6'):
    _, vendors, donor, bodies, root = pairs
    output = root / 'prepared'
    result = surface.prepare_vendor_sd_recovery(donor, output, confirmed=True,
                                                vendor_source=vendors[profile_id])
    return output, result


def test_literal_policy_is_nested_immutable_and_archive_only():
    assert isinstance(policy.PROFILES, tuple) and len(policy.PROFILES) == 11
    assert [p.profile_id for p in policy.PROFILES] == ['s19k-aml-v1.2.6'] + [n+'-aml-v1.2.6' for n in NEW_IDS]
    assert len({(p.archive_bytes, p.archive_sha256) for p in policy.PROFILES}) == 11
    for profile in policy.PROFILES:
        assert 'archive identity only' in profile.label
        assert isinstance(profile.members, tuple) and all(isinstance(m, tuple) for m in profile.members)
        assert len(profile.members) == 5
        assert profile.stock_archive_sha256 == '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad'
        assert profile.loader_sha256 == '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691'
        with pytest.raises(dataclasses.FrozenInstanceError):
            profile.label = 'unsupported mutation'


@pytest.mark.parametrize('name', NEW_IDS)
def test_each_exact_new_archive_selects_schema_and_independent_readback(pairs, name):
    profiles, vendors, donor, bodies, _ = pairs
    key = name + '-aml-v1.2.6'
    chosen = next(p for p in profiles if p.profile_id == key)
    plan = surface.prepare_vendor_sd_recovery(donor, vendor_source=vendors[key])
    assert plan['schema'] == 'dcent.amlogic-resolved-host-inputs/v2'
    assert plan['source_profile_id'] == key and plan['source_package_label'] == chosen.label
    assert plan['state'] == 'resolved-host-input-plan' and plan['output_created'] is False
    output, result = stage(pairs, key)
    assert result['independent_readback_complete'] is False
    for filename, body in bodies[key].items():
        assert (output / filename).read_bytes() == body
    manifest = (output / reader.MANIFEST).read_bytes()
    checked = reader.read_prepared_inputs(output, vendors[key], donor)
    assert checked['independent_readback_complete'] is True
    assert (output / reader.MANIFEST).read_bytes() == manifest
    for flag in ('physical_board_identity_proven', 'custom_payload_verified', 'bootable_card_produced',
                 'external_media_write_authorized', 'vendor_execution_authorized', 'mining_admission'):
        assert result[flag] is False


def test_renamed_exact_source_does_not_use_filename(pairs):
    _, vendors, donor, _, root = pairs
    source = vendors['s21-aml-v1.2.6']
    renamed = root / 'claims-to-be-t21.zip'
    source.rename(renamed)
    result = surface.prepare_vendor_sd_recovery(donor, vendor_source=renamed)
    assert result['source_profile_id'] == 's21-aml-v1.2.6'


def test_same_size_wrong_hash_has_no_output_or_fallback(pairs, monkeypatch):
    _, vendors, donor, _, root = pairs
    source = vendors['s21-aml-v1.2.6']
    body = bytearray(source.read_bytes()); body[50] ^= 1; source.write_bytes(body)
    monkeypatch.setattr(stock, 'read_verified_stock_loader', lambda *_: pytest.fail('stock fallback reached'))
    with pytest.raises(producer.SourceError, match='unique exact'):
        surface.prepare_vendor_sd_recovery(donor, root/'refused', confirmed=True, vendor_source=source)
    assert not (root/'refused').exists()


def test_unknown_size_refused_before_source_body_read(pairs, monkeypatch):
    _, _, donor, _, root = pairs
    source = root / 'unknown.zip'; source.write_bytes(b'inert')
    monkeypatch.setattr(producer, '_read_exact', lambda *_: pytest.fail('unknown size body read'))
    with pytest.raises(producer.SourceError, match='unknown exact'):
        surface.prepare_vendor_sd_recovery(donor, vendor_source=source)


def test_duplicate_identity_is_ambiguous_for_both_phases(pairs, monkeypatch):
    profiles, vendors, donor, _, root = pairs
    output, _ = stage(pairs)
    chosen = next(p for p in profiles if p.profile_id == 's21-aml-v1.2.6')
    duplicate = dataclasses.replace(chosen, profile_id='ambiguous-authored')
    monkeypatch.setattr(producer, '_PROFILES', (*profiles, duplicate))
    monkeypatch.setattr(reader, '_PROFILES', (*profiles, duplicate))
    with pytest.raises(producer.SourceError, match='unique exact'):
        surface.prepare_vendor_sd_recovery(donor, root/'refused', confirmed=True, vendor_source=vendors[chosen.profile_id])
    with pytest.raises(reader.ReadbackError, match='unique exact'):
        reader.read_prepared_inputs(output, vendors[chosen.profile_id], donor)
    assert not (root/'refused').exists()


@pytest.mark.parametrize('prepare', (False, True))
def test_named_s19k_wrappers_remain_strict(pairs, prepare):
    _, vendors, donor, _, root = pairs
    with pytest.raises(producer.SourceError, match='legacy API requires the S19k'):
        if prepare:
            producer.prepare_s19k_aml_sd_inputs(vendors['s21-aml-v1.2.6'], donor, root/'refused', confirmed=True)
        else:
            producer.plan_s19k_aml_sd_sources(vendors['s21-aml-v1.2.6'], donor)
    assert not (root/'refused').exists()


def test_s19k_legacy_schema_field_set_and_manifest_order_remain(pairs):
    _, vendors, donor, _, _ = pairs
    output, result = stage(pairs, 's19k-aml-v1.2.6')
    assert result['schema'] == 'dcent.s19k-aml-resolved-host-inputs/v1'
    assert result['source_package_label'] == 'S19k Pro AML v1.2.6 (archive identity only)'
    assert list(result) == ['schema', 'source_package_label', 'vendor_source', 'stock_loader_source',
        'source_bundle_contains_loader', 'referenced_loader_resolved', 'host_input_set_complete',
        'custom_payload_verified', 'physical_board_identity_proven', 'bootable_card_produced',
        'external_media_write_authorized', 'vendor_execution_authorized', 'mining_admission',
        'network_contact', 'device_contact', 'card_layout', 'source_archives_unchanged',
        'original_pointer_sha256', 'resolved_loader_sha256', 'output_members', 'state',
        'output_created', 'independent_readback_complete']
    assert (output/reader.MANIFEST).read_bytes() == (json.dumps(result, indent=2)+'\n').encode()
    assert reader.read_prepared_inputs(output, vendors['s19k-aml-v1.2.6'], donor)['independent_readback_complete']


def test_other_exact_profile_cannot_substitute_for_staged_input(pairs):
    _, vendors, donor, _, _ = pairs
    output, _ = stage(pairs)
    with pytest.raises(reader.ReadbackError, match='entire output body differs'):
        reader.read_prepared_inputs(output, vendors['t21-aml-v1.2.6'], donor)


@pytest.mark.parametrize('field,value', (
    ('schema', 'dcent.s19k-aml-resolved-host-inputs/v1'),
    ('source_profile_id', 't21-aml-v1.2.6'),
    ('source_package_label', 'invented board detection'),
    ('host_input_set_complete', 1),
))
def test_manifest_cannot_select_schema_identity_label_or_typed_authority(pairs, field, value):
    _, vendors, donor, _, _ = pairs
    output, result = stage(pairs)
    result[field] = value
    (output/reader.MANIFEST).write_text(json.dumps(result))
    with pytest.raises(reader.ReadbackError, match='exact typed manifest'):
        reader.read_prepared_inputs(output, vendors['s21-aml-v1.2.6'], donor)


def test_reader_never_delegates_to_producer_or_stock_parser(pairs, monkeypatch):
    _, vendors, donor, _, _ = pairs
    output, _ = stage(pairs)
    monkeypatch.setattr(producer, '_resolve', lambda *_a, **_k: pytest.fail('producer invoked'))
    monkeypatch.setattr(stock, 'read_verified_stock_loader', lambda *_: pytest.fail('stock parser invoked'))
    assert reader.read_prepared_inputs(output, vendors['s21-aml-v1.2.6'], donor)['independent_readback_complete']


def test_new_profile_preserves_post_sync_file_identity_guard(pairs, monkeypatch):
    _, vendors, donor, _, root = pairs
    real_sync = os.fsync
    def change_file(fd):
        real_sync(fd)
        if stat.S_ISDIR(os.fstat(fd).st_mode) and (root/'prepared'/reader.MANIFEST).exists():
            target = root/'prepared'/'aml_boot_package.enc'
            target.write_bytes(b'x'*target.stat().st_size)
    monkeypatch.setattr(os, 'fsync', change_file)
    with pytest.raises(producer.SourceError, match='named file changed during'):
        stage(pairs)


def test_cli_keeps_two_sources_without_model_or_profile_flag():
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers(dest='command'))
    args = parser.parse_args(['recovery', 'amlogic-vendor', '--source', 'stock.zip', '--vendor-source', 'source.zip'])
    assert args.source == Path('stock.zip') and args.vendor_source == Path('source.zip')
    assert not hasattr(args, 'profile') and not hasattr(args, 'model')


# ─── Held real vendor archives (skipif absent) ──────────────────────────────
# The authored-fixture cases above prove the alternate-profile selection
# machinery. The cases below upgrade the "unknown exact source archive size"
# refusals for every alternate v1.2.6 layout into positively qualified
# resolutions against the REAL held vendor ZIPs and the REAL held Bitmain
# stock downgrade archive, using the committed profile table with no
# monkeypatching. Held sources are only read: identity is compared before
# and after. This remains archive-identity/host-input qualification only —
# no model support, boot, device contact or write authority is claimed.

HELD_ROOT = Path(__file__).resolve().parents[3] / 'research/firmware-archive'
HELD_STOCK = HELD_ROOT / 'bitmain-amlogic-downgrade/bitmain-amlogic-downgrade.zip'
HELD_VENDOR_FILES = {
    's19jpro-aml-v1.2.6': 'SD-awesome-s19jpro-aml-sd-v1.2.6-install.zip',
    's19jpro-a-aml-v1.2.6': 'SD-awesome-s19jpro-a-aml-sd-v1.2.6-install.zip',
    's19j-plus-aml-v1.2.6': 'SD-awesome-s19j-plus-aml-sd-v1.2.6-install.zip',
    's19j-xp-aml-v1.2.6': 'SD-awesome-s19j-xp-aml-sd-v1.2.6-install.zip',
    's19xp-aml-v1.2.6': 'SD-awesome-s19xp-aml-sd-v1.2.6-install.zip',
    's21-aml-v1.2.6': 'SD-awesome-s21-aml-sd-v1.2.6-install.zip',
    's21pro-aml-v1.2.6': 'SD-awesome-s21pro-aml-sd-v1.2.6-install.zip',
    's21plus-aml-v1.2.6': 'SD-awesome-s21plus-aml-sd-v1.2.6-install.zip',
    's21xp-aml-v1.2.6': 'SD-awesome-s21xp-aml-sd-v1.2.6-install.zip',
    't21-aml-v1.2.6': 'SD-awesome-t21-aml-sd-v1.2.6-install.zip',
}


def _held_identity(path):
    info = path.lstat()
    return (info.st_dev, info.st_ino, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, sha(path.read_bytes()))


@pytest.mark.skipif(sys.platform != 'linux', reason='POSIX descriptor publication contract')
class TestHeldAlternateArchiveResolution:
    @pytest.mark.parametrize('profile_id', sorted(HELD_VENDOR_FILES))
    def test_real_held_alternate_archive_resolves_stages_and_reads_back(self, profile_id, tmp_path):
        vendor = HELD_ROOT / HELD_VENDOR_FILES[profile_id]
        if not vendor.is_file() or not HELD_STOCK.is_file():
            pytest.skip(f'held real vendor/stock archives absent for {profile_id}')
        profile = next(p for p in policy.PROFILES if p.profile_id == profile_id)
        before = (_held_identity(vendor), _held_identity(HELD_STOCK))
        output = tmp_path / 'prepared'
        result = surface.prepare_vendor_sd_recovery(HELD_STOCK, output, confirmed=True,
                                                    vendor_source=vendor)
        assert result['schema'] == 'dcent.amlogic-resolved-host-inputs/v2'
        assert result['source_profile_id'] == profile_id
        assert result['source_package_label'] == profile.label
        assert result['state'] == 'host-inputs-staged-pending-independent-readback'
        assert result['independent_readback_complete'] is False
        assert result['card_layout'] is None
        staged = {row['name']: row['sha256'] for row in result['output_members']}
        # The LFS pointer member resolves to the real held stock loader body;
        # every other member is staged byte-exact as pinned in the profile.
        assert staged[producer._LOADER] == profile.loader_sha256
        assert (output / producer._LOADER).stat().st_size == profile.loader_bytes
        for name, _size, digest in profile.members:
            if name != producer._LOADER:
                assert staged[name] == digest
            assert (output / name).is_file() and not (output / name).is_symlink()
        checked = reader.read_prepared_inputs(output, vendor, HELD_STOCK)
        assert checked['status'] == 'exact-five-ordinary-host-inputs-independently-read-back'
        assert checked['independent_readback_complete'] is True
        assert {row['name']: row['sha256'] for row in checked['output_members']} == staged
        for flag in ('bootable_card_produced', 'external_media_write_authorized',
                     'vendor_execution_authorized', 'custom_payload_verified', 'mining_admission'):
            assert checked[flag] is False
        # Held knowledge-base sources were only read.
        assert (_held_identity(vendor), _held_identity(HELD_STOCK)) == before

    def test_wrong_profile_held_pair_still_refuses(self, tmp_path):
        """No alternate layout borrows another profile's exact identity."""
        vendor = HELD_ROOT / HELD_VENDOR_FILES['s21-aml-v1.2.6']
        other = HELD_ROOT / HELD_VENDOR_FILES['t21-aml-v1.2.6']
        if not vendor.is_file() or not other.is_file() or not HELD_STOCK.is_file():
            pytest.skip('held real vendor/stock archives absent')
        with pytest.raises(producer.SourceError, match='legacy API requires the S19k'):
            producer.plan_s19k_aml_sd_sources(vendor, HELD_STOCK)
        output = tmp_path / 'staged'
        surface.prepare_vendor_sd_recovery(HELD_STOCK, output, confirmed=True,
                                           vendor_source=vendor)
        # s21 staged bytes cannot be read back against the t21 archive.
        with pytest.raises(reader.ReadbackError):
            reader.read_prepared_inputs(output, other, HELD_STOCK)
