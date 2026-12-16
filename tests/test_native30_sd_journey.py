"""Actual seven-route CLI/UI updates and final-output identity controls."""
import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import time

import pytest

from dcent_toolbox.core import native_sd_journey as journey
from dcent_toolbox.core.zynq_native_sd_card import validate_zynq_native_card

ROOT = Path(os.environ.get('DCENT_NATIVE_SD_TEST_ROOT', Path(__file__).resolve().parents[3]))
TARGETS = tuple(journey.ZYNQ_MODELS.values())


@pytest.fixture(scope='module')
def held():
    receipt = ROOT/'internal development notes'
    if not receipt.exists():
        pytest.skip('retained seven-target native30 preparation fixtures unavailable')
    data = json.loads(receipt.read_bytes())
    assert data['status'] == 'PASS' and len(data['operations']) == 21
    result = {}
    for row in data['fixtures']:
        target = row['target']
        candidate = ROOT/'projects/dcentos/output/beta-enablement-20260907/native30-zynq-sd-private-v1'/target/'dcentos-sd.img'
        if os.name == 'nt':
            current = ROOT/'projects/dcentos/output/beta-enablement-20260907/native30-zynq-sd-snapshot-fixtures-v1'/target/'dcentos-sd.img'
        else:
            current = Path(row['current'])
        assert candidate.is_file() and current.is_file()
        assert hashlib.sha256(current.read_bytes()).hexdigest() == row['current_pin']['sha256']
        result[target] = (candidate,current,row)
    assert set(result) == set(TARGETS)
    return result


@pytest.mark.parametrize('target',TARGETS)
def test_actual_cli_review(held,target,capsys):
    from dcent_toolbox.cli.commands import sdcard
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(['sdcard','native','prepare','--board-target',target,'--image',str(held[target][0])])
    args.output_format = 'json'
    assert args.func(args) == 0
    record = json.loads(capsys.readouterr().out)['result']
    assert record['state'] == 'native_sd_image_reviewed'
    assert record['qualified_full_candidate'] and record['output_directory'] is None
    assert record['board_target'] == target and record['release_authentication_verified'] is False


@pytest.mark.parametrize('target',TARGETS)
def test_foreign_targets_refuse(held,target,tmp_path):
    for other in TARGETS:
        if other == target:
            continue
        with pytest.raises(ValueError):
            journey.plan_native_sd(board_target=other,action='prepare',image=held[target][0],output=tmp_path/'out')
        assert not (tmp_path/'out').exists()


@pytest.mark.asyncio
@pytest.mark.parametrize('target',TARGETS)
async def test_real_form_populated_update(held,target,tmp_path,record_property):
    from textual.app import App
    from dcent_toolbox.tui.tools import list_tools
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    spec = next(s for s in list_tools() if s.name == 'native-sd-files')
    assert not spec.requires_target and not spec.is_dcent_os_install
    candidate,current,fixture = held[target]
    values = {'model':next(k for k,v in journey.MODELS.items() if v==target),
              'action':'update','image':str(candidate),'current_image':str(current),
              'output':str(tmp_path/'output')}
    app = App()
    async with app.run_test(size=(110,45)) as pilot:
        form = ArgPromptModal(spec.title,spec.args)
        await app.push_screen(form)
        await pilot.pause()
        for key,value in values.items():
            form._widgets[key].value = value
        collected,errors = form._collect()
        assert not errors
        form.dismiss(collected)
        await pilot.pause()
        modal = ProofLadderConfirm(spec,[],collected,fx=False)
        await app.push_screen(modal)
        start = time.monotonic()
        while modal.phase not in ('plan-ready','plan-failed') and time.monotonic()-start < 180:
            await asyncio.sleep(0.02)
        assert modal.phase == 'plan-ready', (modal.phase,modal._plan_result)
        assert not (tmp_path/'output').exists()
        modal.action_authorise()
        while modal.final_result is None and time.monotonic()-start < 360:
            await asyncio.sleep(0.02)
        record_property('complete_form_seconds',time.monotonic()-start)
        assert modal.final_result and modal.final_result.ok, (modal.phase,modal.final_result)
        assert modal.final_result.device_contact == 'none'
        assert modal.final_result.proof_ladder_state == 'local_artifact_only'
        modal.action_cancel()
    observed = validate_zynq_native_card(tmp_path/'output',target,current_snapshot=True)
    assert observed['partition_sha256'][-1] == fixture['data']['sha256']
    assert hashlib.sha256(current.read_bytes()).hexdigest() == fixture['current_pin']['sha256']


@pytest.mark.parametrize('target',('am1-s9i','am2-s17p'))
@pytest.mark.parametrize('seam',('prepared','output_verified'))
def test_rebound_valid_output_data_refused(held,target,seam,tmp_path):
    candidate,current,fixture = held[target]
    plan = journey.plan_native_sd(board_target=target,action='update',image=candidate,
                                  current_image=current,output=tmp_path/'output')
    accepted = []

    def mutate(checkpoint):
        if checkpoint != seam:
            return
        image = tmp_path/'output/dcentos-sd.img'
        raw = bytearray(image.read_bytes())
        offset = raw.find(b'retained-example',plan['inspection']['data_offset'])
        assert offset >= plan['inspection']['data_offset']
        raw[offset] = ord('R')
        image.write_bytes(raw)
        whole = hashlib.sha256(raw).hexdigest()
        data = hashlib.sha256(raw[plan['inspection']['data_offset']:]).hexdigest()
        sidecar = Path(str(image)+'.manifest.json')
        metadata = json.loads(sidecar.read_bytes())
        metadata['image_sha256'] = whole
        metadata['artifacts']['data.ext4']['sha256'] = data
        metadata['partitions'][-1]['sha256'] = data
        sidecar.write_bytes((json.dumps(metadata,indent=2)+'\n').encode())
        receipt = tmp_path/'output/toolbox-preparation.json'
        report = json.loads(receipt.read_bytes())
        report['output_image_sha256'] = whole
        receipt.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        observed = validate_zynq_native_card(image,target,current_snapshot=True)
        assert observed['qualified_full_candidate'] and observed['partition_sha256'][-1] == data
        assert data != fixture['data']['sha256']
        accepted.append(True)

    with pytest.raises(ValueError,match='Prepared boot/root/data bytes differ'):
        journey.execute_native_sd(plan,fault=mutate)
    assert accepted == [True]


def test_cli_has_no_device_writer_and_catalog_has_all_models():
    from dcent_toolbox.cli.commands import sdcard
    from dcent_toolbox.tui.tools import list_tools
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    with pytest.raises(SystemExit):
        parser.parse_args(['sdcard','native','prepare','--board-target','am1-s9i','--image','example.img','--device','/dev/example'])
    spec = next(s for s in list_tools() if s.name=='native-sd-files')
    assert set(next(a for a in spec.args if a.name=='model').choices) == set(journey.MODELS)
