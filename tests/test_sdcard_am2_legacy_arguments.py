"""Normal parser/handler tests; builder, donor, writer and transport are spies."""
import argparse
import json

import pytest

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import am2_external_media


def parsed(*argv):
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(['sdcard', 'am2-build', *argv])
    args.output_format = 'json'
    return args


def closed_io(monkeypatch, *, allow_prepare):
    calls = []

    def prepare(target, **kwargs):
        calls.append((target, kwargs))
        if not allow_prepare:
            raise AssertionError('legacy rejection must not enter a builder')
        return {'board_target': target, 'success': True,
                'state': 'donor_verified_build_ready', 'device_contact': 'none',
                'block_device_write': 'none', 'persistent_install_authorized': False,
                'nand_mutation_authorized': False, 'message': 'authored no-I/O result'}

    async def forbidden_writer(*args, **kwargs):
        raise AssertionError('no block device writer may run')

    monkeypatch.setattr(am2_external_media, 'prepare_am2_external_media', prepare)
    monkeypatch.setattr(sdcard, 'write_sdcard', forbidden_writer)
    return calls


def test_real_remainder_separator_reaches_existing_s17_donor_review(monkeypatch, capsys):
    args = parsed('--', '--variant', 's17p', '--verify-donor-only')
    # Actual argparse.REMAINDER preserves the separator; the handler owns it.
    assert args.build_args == ['--', '--variant', 's17p', '--verify-donor-only']
    calls = closed_io(monkeypatch, allow_prepare=True)
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and calls[0][0] == 'am2-s17p'
    assert calls[0][1]['execute'] is False
    assert result['state'] == 'donor_verified_build_ready'
    assert result['block_device_write'] == 'none'


def test_existing_typed_dry_run_does_not_need_a_separator(monkeypatch, capsys):
    args = parsed('--board-target', 'am2-s17p', '--dry-run')
    assert args.build_args == []
    calls = closed_io(monkeypatch, allow_prepare=True)
    args.func(args)
    json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and calls[0][0] == 'am2-s17p'
    assert calls[0][1]['execute'] is False


def test_existing_direct_handler_remainder_without_separator_stays_valid(monkeypatch, capsys):
    args = parsed()
    args.build_args = ['--variant', 's17p', '--verify-donor-only']
    calls = closed_io(monkeypatch, allow_prepare=True)
    sdcard.run_am2_build(args)
    json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and calls[0][0] == 'am2-s17p'
    assert calls[0][1]['execute'] is False


@pytest.mark.parametrize('remainder', [
    ['--', '--erase'],
    ['--', '--variant', 's21'],
    ['--', '--', '--variant', 's17p'],
    ['--', '--variant', '../../s17p'],
])
def test_separator_does_not_bypass_allowlist_or_traversal(monkeypatch, capsys, remainder):
    args = parsed(*remainder)
    calls = closed_io(monkeypatch, allow_prepare=False)
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert result['success'] is False and result['error_state'] == 'legacy_arg_refused'
    assert calls == []


def test_explicit_conflicting_target_stays_refused(monkeypatch, capsys):
    args = parsed('--board-target', 'am2-s19pro', '--', '--variant', 's17p')
    calls = closed_io(monkeypatch, allow_prepare=False)
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert result['success'] is False and result['error_state'] == 'legacy_arg_refused'
    assert 'conflicting' in result['error']
    assert calls == []


@pytest.mark.parametrize('acknowledged', [False, True])
def test_forwarded_donor_only_never_writes_a_requested_device(monkeypatch, capsys, acknowledged):
    options = ['--board-target', 'am2-s17p', '--device', 'never-open-device']
    if acknowledged:
        options.append('--accept-lab-media')
    args = parsed(*options, '--', '--verify-donor-only')
    calls = closed_io(monkeypatch, allow_prepare=True)
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert len(calls) == 1 and calls[0][1]['execute'] is False
    assert result['state'] == ('media_write_plan_ready' if acknowledged else 'lab_ack_required')
    assert result['block_device_write'] == 'none'
    assert result['persistent_install_authorized'] is False
    assert result['nand_mutation_authorized'] is False
