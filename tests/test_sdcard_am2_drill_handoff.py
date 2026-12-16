"""AM2 drill lookup/handoff only; every builder invocation is an authored spy."""
import argparse
import json
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import vnish_sd_builder


def _checkout(tmp_path, monkeypatch, *, with_builder=True):
    monkeypatch.setenv('COLUMNS', '40')  # Real Rich console must never wrap machine JSON.
    root = tmp_path / 'renamed-checkout'
    core = root / 'projects' / 'dcent-toolbox' / 'src' / 'dcent_toolbox' / 'core'
    core.mkdir(parents=True)
    (root / 'knowledge-base').mkdir()
    builder = root / 'projects' / 'dcentos' / 'scripts' / 'build_sd_s19pro.sh'
    builder.parent.mkdir(parents=True)
    if with_builder:
        builder.write_text('INERT authored fixture; never execute\n', encoding='utf-8')
    monkeypatch.setattr(vnish_sd_builder, '__file__', str(core / 'vnish_sd_builder.py'))
    monkeypatch.setattr(sdcard, '__file__', str(core.parent / 'cli' / 'commands' / 'sdcard.py'))

    async def no_writer(*args, **kwargs):
        raise AssertionError('drill handler must not invoke a block-device writer')

    monkeypatch.setattr(sdcard, 'write_sdcard', no_writer)
    return root, builder


def _parsed(*options):
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    # Drill options precede target: preserve the existing REMAINDER contract.
    args = parser.parse_args(['sdcard', 'am2-drill', *options, '192.0.2.25'])
    args.output_format = 'json'
    return args


def _spy(monkeypatch, *, returncode=0, error=None):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        if error is not None:
            raise error
        return SimpleNamespace(returncode=returncode, stdout='', stderr='authored builder refusal' if returncode else '')

    monkeypatch.setattr(sdcard.subprocess, 'run', run)
    return calls


@pytest.mark.parametrize('runtime_config', [None, 'configs/runtime config.toml', r'C:\configs\runtime.toml'])
def test_actual_sibling_lookup_and_runtime_handoff(tmp_path, monkeypatch, capsys, runtime_config):
    root, builder = _checkout(tmp_path, monkeypatch)
    options = ['--artifact-dir', 'retained-backup']
    if runtime_config is not None:
        options += ['--runtime-config', runtime_config]
    args = _parsed(*options)
    calls = _spy(monkeypatch)
    args.func(args)
    report = json.loads(capsys.readouterr().out)
    assert report['success'] is True
    assert calls == [(['bash', str(builder)], dict(check=False, capture_output=True, text=True))]
    assert not (root / 'projects' / 'dcent-toolbox' / 'dcentos').exists()
    runtime = report['actions']['runtime']
    expected = ['dcent', 'install', '192.0.2.25', '--runtime-only', '--runtime-binary', '<path/to/dcentrald>']
    if runtime_config is not None:
        expected += ['--runtime-config', runtime_config]
        assert '--runtime-config ' + runtime_config in runtime['command_display']
    else:
        assert '--runtime-config' not in runtime['command_display']
    assert runtime['argv'] == expected + ['--artifact-dir', 'retained-backup']
    assert report['actions']['lab']['argv'] == ['dcent', 'backup', 'rollback', '192.0.2.25', '--artifact-dir', 'retained-backup']
    assert report['actions']['persistent']['state'] == 'unavailable'
    assert report['actions']['persistent']['argv'] == []


def test_missing_sibling_builder_refuses_without_handoff(tmp_path, monkeypatch, capsys):
    _, builder = _checkout(tmp_path, monkeypatch, with_builder=False)
    calls = _spy(monkeypatch)
    args = _parsed('--artifact-dir', 'retained-backup')
    args.func(args)
    report = json.loads(capsys.readouterr().out)
    assert report['success'] is False and str(builder) in report['error']
    assert 'actions' not in report and calls == []


@pytest.mark.parametrize('failure', ['native', 'launch'])
def test_builder_failure_never_advertises_a_successful_drill(tmp_path, monkeypatch, capsys, failure):
    _, builder = _checkout(tmp_path, monkeypatch)
    calls = _spy(monkeypatch, returncode=7 if failure == 'native' else 0,
                 error=OSError('authored no-launch failure') if failure == 'launch' else None)
    args = _parsed('--artifact-dir', 'retained-backup')
    args.func(args)
    report = json.loads(capsys.readouterr().out)
    assert report['success'] is False and 'actions' not in report
    assert len(calls) == 1 and calls[0][0] == ['bash', str(builder)]
    assert ('authored builder refusal' if failure == 'native' else 'authored no-launch failure') in report['error']


@pytest.mark.parametrize('unsafe', ['/never-open', '../never-open', r'\never-open'])
def test_existing_traversal_refusal_still_precedes_builder(tmp_path, monkeypatch, capsys, unsafe):
    _checkout(tmp_path, monkeypatch)
    calls = _spy(monkeypatch)
    args = _parsed('--artifact-dir', 'retained-backup')
    args.build_args = [unsafe]
    args.func(args)
    report = json.loads(capsys.readouterr().out)
    assert report['success'] is False and 'path traversal' in report['error']
    assert calls == []


def test_existing_builder_arguments_are_not_rewritten(tmp_path, monkeypatch, capsys):
    _, builder = _checkout(tmp_path, monkeypatch)
    calls = _spy(monkeypatch)
    args = _parsed('--artifact-dir', 'retained-backup')
    args.build_args = ['--variant', 's17p', '--verify-donor-only']
    args.func(args)
    report = json.loads(capsys.readouterr().out)
    assert report['success'] is True
    assert calls[0][0] == ['bash', str(builder), '--variant', 's17p', '--verify-donor-only']
