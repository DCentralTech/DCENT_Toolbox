"""Optional CLI parsing/privacy/Linux boundary; no helper/formatter execution."""
import argparse
import json
from types import SimpleNamespace

import pytest
from dcent_toolbox.cli.commands import sdcard,sdcard_entropy


def parser():
    value=argparse.ArgumentParser();sdcard.register(value.add_subparsers(dest='command'))
    return value


def arguments(action='data'):
    common=['--device-id','TEST-ONLY-DECLARATION','--board-target','am2-s19',
            '--transaction-id','22222222-2222-4222-8222-222222222222']
    if action=='prepare-package':
        return ['sdcard','entropy',action,'--output','/tmp/TEST-new',
                '--helper','/tmp/TEST-helper','--helper-sha256','a'*64,*common]
    return ['sdcard','entropy',action,'--image','/tmp/TEST-source.img','--public-key','/tmp/TEST-public.pem',
            '--package','/tmp/TEST-package','--output','/tmp/TEST-data','--tool-pins','/tmp/TEST-tools.json',
            '--version','0.10.0',*common]


@pytest.mark.parametrize('action',['prepare-package','data'])
def test_optional_parser_routes_only_selected_action_without_writer(action,monkeypatch):
    captured=[]
    def selected(name):
        assert name=='dcent_toolbox.core.'+('device_entropy' if action=='prepare-package' else 'native_sd_entropy_data')
        return SimpleNamespace(main=lambda argv:captured.append(argv) or 0)
    monkeypatch.setattr(sdcard_entropy.importlib,'import_module',selected)
    args=parser().parse_args(arguments(action))
    monkeypatch.setattr(sdcard_entropy.sys,'platform','linux')
    assert args.func(args)==0 and len(captured)==1
    assert '--device' not in captured[0] and '--current-image' not in captured[0]
    if action=='data':assert '--target' in captured[0] and '--board-target' not in captured[0]
    else:assert captured[0][0]=='prepare'


def test_plan_flag_is_passed_to_non_consuming_core(monkeypatch):
    calls=[]
    monkeypatch.setattr(sdcard_entropy.importlib,'import_module',lambda _name:SimpleNamespace(main=lambda argv:calls.append(argv) or 0))
    args=parser().parse_args(arguments()+['--plan'])
    monkeypatch.setattr(sdcard_entropy.sys,'platform','linux')
    assert args.func(args)==0
    assert calls[0].count('--plan')==1


def test_other_host_refusal_does_not_import_linux_core_or_disclose_declaration(monkeypatch,capsys):
    args=parser().parse_args(arguments())
    def forbidden(_name):pytest.fail('optional platform refusal imported Linux core')
    monkeypatch.setattr(sdcard_entropy.importlib,'import_module',forbidden)
    monkeypatch.setattr(sdcard_entropy.sys,'platform','win32')
    assert args.func(args)==1
    output=capsys.readouterr();assert output.out==''
    assert json.loads(output.err)=={'status':'optional_entropy_requires_linux','installation_performed':False}
    assert args.device_id not in output.err


def test_import_failure_prints_only_sanitized_error_type(monkeypatch,capsys):
    args=parser().parse_args(arguments())
    def failed(_name):raise ImportError('TEST PRIVATE seed/data digest and declaration')
    monkeypatch.setattr(sdcard_entropy.importlib,'import_module',failed)
    monkeypatch.setattr(sdcard_entropy.sys,'platform','linux')
    assert args.func(args)==1
    output=capsys.readouterr();assert output.out==''
    assert json.loads(output.err)=={'status':'optional_entropy_incomplete','error_type':'ImportError','installation_performed':False}
    assert 'TEST PRIVATE' not in output.err and args.device_id not in output.err


@pytest.mark.parametrize('mode',[['entropy','--help'],['entropy','data','--help'],['entropy','prepare-package','--help']])
def test_each_optional_help_has_fund_and_no_physical_writer(mode,capsys):
    with pytest.raises(SystemExit) as stopped:parser().parse_args(['sdcard',*mode])
    assert stopped.value.code==0
    text=capsys.readouterr().out
    assert 'https://d-central.tech/fund/' in text
    assert '--device ' not in text and '--current-image' not in text


@pytest.mark.parametrize('argv,handler,expected',[
    (['sdcard','guide'],'run_guide',{'model':'S9'}),
    (['sdcard','build','TEST-boot-dir'],'run_build',{'model':'S9','output':'dcentos-sd.img','size':64}),
    (['sdcard','validate','TEST-boot-dir'],'run_validate',{'boot_dir':'TEST-boot-dir'}),
    (['sdcard','write','TEST-source.img','--device','/dev/TEST-ONLY-NOT-A-DEVICE'],
     'run_write',{'verify':True,'write_yes':False,'platform':'auto','chunk_size':4}),
])
def test_existing_sdcard_parse_routes_and_defaults_unchanged(argv,handler,expected):
    # Parse only. No writer, transport, filesystem validator or device runs.
    args=parser().parse_args(argv)
    assert args.func is getattr(sdcard,handler)
    assert not hasattr(args,'entropy_action')
    assert all(getattr(args,key)==value for key,value in expected.items())
