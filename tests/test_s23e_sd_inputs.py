# SPDX-License-Identifier: GPL-3.0-only
"""Exact public stock input preparation; never touch hardware or sign."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.core import s23e_sd_inputs as inputs
from dcent_toolbox.core import sd_first_install as sfi
from dcent_toolbox.core.current_sd_copy import _backend_available


@pytest.fixture(scope='module')
def public_bmu():
    configured = os.environ.get('DCENT_S23E_PUBLIC_BMU')
    if configured:
        path = Path(configured)
        assert path.is_file(), f'S23e BMU fixture is missing: {path}'
        return path
    pytest.skip('Set DCENT_S23E_PUBLIC_BMU to the exact public S23e stock image')


@pytest.fixture
def private_output_parent(tmp_path):
    if not _backend_available():
        pytest.skip('S23e file export requires the Linux anchored-file backend')
    directory = tmp_path / 'private'
    directory.mkdir(mode=0o700)
    return directory


def test_actual_signature_chain_precedes_boot_inspection(public_bmu):
    result = inputs.inspect_s23e_sd_inputs(public_bmu)
    assert result['source_bmu']['sha256'] == inputs.PUBLIC_BMU[1]
    assert result['authentication'] == {
        'verifier': 'existing bundled-root BMU chain', 'root_key_id': 's21-hyd',
        'miner_certificate_verified': True, 'all_component_signatures_verified': True,
        'master_signature_verified': True, 'miner_type_match': True,
    }
    assert result['files']['stock-kernel.zImage']['sha256'] == '7719391a2c3893ae0dd4b8fe45c9998bf56b843187233332af5f59d443923e87'
    assert result['structural_inspection']['loader_plan']['supported_standard_contract'] is True
    assert result['vendor_updater_exported'] is False
    for field in ('install_authorized', 'device_write_authorized', 'bootable_sd_image',
                  'physical_controller_identity_verified', 'physical_boot_verified',
                  'resident_loader_signature_admission_verified'):
        assert result[field] is False
    assert 'read kernel sig fail!!!' in result['retained_loader_model_boundary']['observation']


@pytest.mark.parametrize('location', ['certificate', 'kernel-body', 'component-signature', 'master'])
def test_corruption_stops_before_boot_parse_and_output(private_output_parent, public_bmu, monkeypatch, location):
    raw = bytearray(public_bmu.read_bytes())
    header = BmuSingleHeader.from_bytes(raw[:2048])
    kernel = next(c for c in header.files if c.name == 'uImage')
    offsets = {'certificate': 1048, 'kernel-body': kernel.data_offset + 64,
               'component-signature': kernel.sig_offset, 'master': len(raw) - 1}
    raw[offsets[location]] ^= 1
    altered = private_output_parent / 'altered.bmu'
    altered.write_bytes(raw)
    def forbidden(*args, **kwargs):
        raise AssertionError('boot parser must never run before authentication')
    monkeypatch.setattr(inputs, 'inspect_zynq_bmu_boot', forbidden)
    output = private_output_parent / 'never-created'
    with pytest.raises(inputs.S23eInputExportError, match='signature chain') as caught:
        inputs.export_s23e_sd_inputs(altered, output)
    assert caught.value.outcome['output_created'] is False
    assert not output.exists()


@pytest.mark.parametrize('link_kind', ['symlink', 'hardlink'])
def test_source_must_be_an_ordinary_single_link(tmp_path, link_kind, public_bmu):
    source = tmp_path / 'source.bmu'
    source.write_bytes(public_bmu.read_bytes())
    link = tmp_path / 'link.bmu'
    if link_kind == 'symlink':
        link.symlink_to(source)
    else:
        link.hardlink_to(source)
    with pytest.raises(ValueError, match='ordinary|links'):
        inputs.inspect_s23e_sd_inputs(link)


def test_real_export_is_independently_source_authenticated(private_output_parent, public_bmu):
    output = private_output_parent / 'exported'
    exported = inputs.export_s23e_sd_inputs(public_bmu, output)
    doc = exported['document']
    assert exported['export_outcome']['accepted'] is True
    assert exported['export_outcome']['directory_fsync_completed'] is True
    assert exported['export_outcome']['parent_fsync_completed'] is True
    assert inputs.verify_s23e_sd_inputs(public_bmu, output) == doc
    assert {p.name for p in output.iterdir()} == set(doc['files']) | {inputs.MANIFEST}
    assert {'minerfs.image.gz', 'update.image.gz', 'uEnv.txt'}.isdisjoint(p.name for p in output.iterdir())
    for name, row in doc['files'].items():
        raw = (output / name).read_bytes()
        assert (len(raw), hashlib.sha256(raw).hexdigest()) == (row['bytes'], row['sha256'])
    assert not (output / 'stock-kernel.zImage.sig').exists()
    assert json.loads((output / inputs.MANIFEST).read_text()) == doc


def test_stock_input_route_resumes_same_inode_and_preserves_legacy_receipt(private_output_parent, public_bmu):
    complete = private_output_parent / "legacy"
    old = inputs.export_s23e_sd_inputs(public_bmu, complete)["document"]
    resumed = private_output_parent / "resumed"
    resumed.mkdir(mode=0o700)
    member = "stock-kernel.zImage"
    prefix = (complete / member).read_bytes()[:65537]
    (resumed / member).write_bytes(prefix)
    (resumed / member).chmod(0o600)
    inode = (resumed / member).stat().st_ino

    result = inputs.process_stock_boot_inputs(inputs.TARGET, public_bmu, "resume", resumed)
    assert result["output_readback_matches"] and result["retained_prefix_bytes"] == {member: len(prefix)}
    assert result["receipt"] == old
    assert (resumed / member).stat().st_ino == inode
    assert {item.name: item.read_bytes() for item in resumed.iterdir()} == {
        item.name: item.read_bytes() for item in complete.iterdir()
    }
    verify = inputs.process_stock_boot_inputs(inputs.TARGET, public_bmu, "verify", resumed)
    assert verify["output_readback_matches"] and verify["receipt"] == old


@pytest.mark.parametrize('tamper', ['kernel', 'receipt', 'extra-updater'])
def test_export_receipt_never_becomes_an_authority(private_output_parent, public_bmu, tamper):
    output = private_output_parent / 'exported'
    inputs.export_s23e_sd_inputs(public_bmu, output)
    if tamper == 'extra-updater':
        (output / 'update.image.gz').write_bytes(b'not an allowed output')
    else:
        name = 'stock-kernel.zImage' if tamper == 'kernel' else inputs.MANIFEST
        body = bytearray((output / name).read_bytes())
        body[-1] ^= 1
        (output / name).write_bytes(body)
    with pytest.raises(ValueError, match='namespace differs|input differs'):
        inputs.verify_s23e_sd_inputs(public_bmu, output)


def test_existing_output_is_preserved(private_output_parent, public_bmu):
    output = private_output_parent / 'existing'
    output.mkdir()
    sentinel = output / 'keep'
    sentinel.write_bytes(b'unchanged')
    with pytest.raises(inputs.S23eInputExportError) as caught:
        inputs.export_s23e_sd_inputs(public_bmu, output)
    assert caught.value.outcome == {'accepted': False, 'output_created': False,
        'files_synced': 0, 'directory_fsync_completed': False, 'parent_fsync_completed': False}
    assert sentinel.read_bytes() == b'unchanged'


def test_partial_write_failure_is_reported_truthfully(private_output_parent, public_bmu, monkeypatch):
    real_write = inputs._write
    def fail_later(directory, name, chunks):
        if name == 'devicetree.dtb':
            raise OSError('deliberate ordinary-file write failure')
        return real_write(directory, name, chunks)
    monkeypatch.setattr(inputs, '_write', fail_later)
    output = private_output_parent / 'partial'
    with pytest.raises(inputs.S23eInputExportError, match='deliberate') as caught:
        inputs.export_s23e_sd_inputs(public_bmu, output)
    state = caught.value.outcome
    assert state['accepted'] is False and state['output_created'] is True
    assert state['files_synced'] == 2
    assert sorted(p.name for p in output.iterdir()) == ['BOOT.bin', 'BOOT.bin.sig']
    assert state['directory_fsync_completed'] is False


def test_output_parent_must_be_owned_and_not_shared_writable(private_output_parent, public_bmu):
    parent = private_output_parent / 'shared'
    parent.mkdir(mode=0o777)
    parent.chmod(0o777)
    with pytest.raises(inputs.S23eInputExportError, match='Owned output parent') as caught:
        inputs.export_s23e_sd_inputs(public_bmu, parent / 'output')
    assert caught.value.outcome['output_created'] is False


def test_export_source_mutation_during_verification_is_rejected(tmp_path, public_bmu, monkeypatch):
    source = tmp_path / 'source.bmu'
    source.write_bytes(public_bmu.read_bytes())
    real_verify = inputs.verify_bmu
    def mutate_source(*args, **kwargs):
        report = real_verify(*args, **kwargs)
        with source.open('r+b') as stream:
            stream.seek(-1, 2)
            stream.write(b'changed')
        return report
    monkeypatch.setattr(inputs, 'verify_bmu', mutate_source)
    with pytest.raises(ValueError, match='Original stock BMU changed'):
        inputs.inspect_s23e_sd_inputs(source)


@pytest.mark.parametrize('dry_run', [False, True])
def test_device_request_never_reads_payload_or_calls_writer(monkeypatch, dry_run):
    def forbidden(*args, **kwargs):
        raise AssertionError('device request must terminate without payload IO or writer')
    monkeypatch.setattr(inputs, 'inspect_s23e_sd_inputs', forbidden)
    monkeypatch.setattr(inputs, 'export_s23e_sd_inputs', forbidden)
    monkeypatch.setattr(sfi, 'write_sdcard', forbidden)
    result = sfi.plan_sd_first_install(inputs.TARGET, Path('not-opened'),
        device='/dev/sdz', dry_run=dry_run, yes=True)
    assert result['sd_first_state'] == sfi.SdFirstState.DEVICE_WRITE_NOT_AUTHORIZED
    assert result['device_contact'] == 'none' and result['write_outcome'] == 'not_authorized'
    assert result['supported'] is False


def test_dry_run_does_not_create_requested_output(tmp_path, public_bmu):
    output = tmp_path / 'must-not-exist'
    result = sfi.plan_sd_first_install(inputs.TARGET, public_bmu, dry_run=True, output_path=output)
    assert result['sd_first_state'] == sfi.SdFirstState.VENDOR_INPUTS_VERIFIED
    assert result['supported'] is False and result['write_result'] is None
    assert not output.exists()


@pytest.mark.parametrize('target', ['am2-s23', 'am2-s23-hydro', 'am2-s23e-u2h-extra'])
def test_adjacent_s23_names_do_not_inherit_the_exact_input_profile(target, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError('unqualified adjacent model must not enter exact S23e reader')
    monkeypatch.setattr(inputs, 'inspect_s23e_sd_inputs', forbidden)
    result = sfi.plan_sd_first_install(target, Path('not-opened'), dry_run=True)
    assert result['sd_first_state'] == sfi.SdFirstState.STRUCTURAL_REFUSAL
    assert result['supported'] is False


def test_missing_payload_requests_original_stock_not_installable_runtime():
    result = sfi.plan_sd_first_install(inputs.TARGET, None, dry_run=True)
    assert result['sd_first_state'] == sfi.SdFirstState.PAYLOAD_REQUIRED
    assert result['supported'] is False
    assert 'FR-1.8 BMU' in result['message']
