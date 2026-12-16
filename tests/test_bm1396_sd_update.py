"""Actual TEST Ed25519 and BM ext4; boot/root reader and geometry explicitly stubbed.

Real full-size signed BM1396 images are qualified separately. These portable
fixtures exercise composition, reader dispatch and retained-data custody.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.test_bm1396_retained_data import pristine, IDENTITY  # noqa: F401,F811
from dcent_toolbox.core import bm1396_sd_media as bm
from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as update
from dcent_toolbox.core import native_sd_journey as journey

OFFSET=2*1024**2
PARTS=((2048,1024,0x0c),(3072,1024,0x83),(4096,131072,0x83))


@pytest.fixture
def authored(pristine,tmp_path,monkeypatch):  # noqa: F811 - imported pytest fixture
    private=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public=private.public_key()
    monkeypatch.setattr(install,'_load_release_pubkey_bytes',lambda:public.public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw))
    monkeypatch.setattr(bm,'IMAGE_BYTES',OFFSET+media.DATA_BYTES)
    monkeypatch.setattr(bm,'PARTITIONS',PARTS)
    monkeypatch.setattr(media.current_native_release,'validate_current_native_release',
                        lambda *a,**kw:pytest.fail('BM1396 dispatched to generic native reader'))

    def make(target,*,policy=True,pending=False,compat=None):
        inputs=tmp_path/'release';prior=tmp_path/'prior';jobs=tmp_path/'jobs'
        for directory in (inputs,prior,jobs):directory.mkdir(mode=0o700)
        image=inputs/'release.img';prefix=bytearray(OFFSET)
        for index,(start,count,kind) in enumerate(PARTS):
            struct.pack_into('<B3sB3sII',prefix,446+index*16,128 if index==0 else 0,
                             b'\xfe\xff\xff',kind,b'\xfe\xff\xff',start,count)
        prefix[510:512]=b'\x55\xaa'
        raw=bytes(prefix)+pristine;image.write_bytes(raw)
        document={'schema':bm.SCHEMA,'board_target':target,'image':image.name,
                  'partitions':[{'index':i+1,'start_sector':s,'sectors':c,'type':k}
                                for i,(s,c,k) in enumerate(PARTS)],
                  'artifacts':{'data.ext4':media.pin(pristine)}}
        Path(str(image)+'.manifest.json').write_bytes(media.encoded(document))
        Path(str(image)+'.sig').write_bytes(private.sign(raw))
        Path(str(image)+'.runtime-image.json').write_bytes(b'TEST stubbed inner runtime')
        Path(str(image)+'.runtime-image.sig').write_bytes(b'R'*64)
        data=prior/'data.ext4';data.write_bytes(pristine)
        values={'dcentrald.toml':b'# saved config\n[mining]\nenabled=false\n',
                'dcentrald':b'OLD EXECUTABLE MUST REMAIN INERT\x00\xff',
                'operator-notes':b'owned settings and history'}
        if compat is not None:values['dcentos-compat']=compat
        for i,(name,body) in enumerate(values.items()):
            value=tmp_path/('value-'+str(i));value.write_bytes(body)
            subprocess.run(['debugfs','-w','-R','write '+str(value)+' /'+name,str(data)],
                           check=True,capture_output=True,timeout=30)
        if pending:
            for name in ['/.dcent-deploy-recovery','/.dcent-deploy-recovery/.deploy-lease']:
                subprocess.run(['debugfs','-w','-R','mkdir '+name,str(data)],check=True,capture_output=True,timeout=30)
        old_prefix=bytearray(prefix);old_prefix[10000]^=1
        used=data.read_bytes();snapshot=prior/'old-card.img';snapshot.write_bytes(bytes(old_prefix)+used+b'\0'*4096)
        pins={str(p):media.pin(p.read_bytes()) for directory in (inputs,prior) for p in directory.iterdir()}

        def reader(path,selected,*,version,channel,pubkey):
            actual=Path(path).read_bytes();key=serialization.load_pem_public_key(Path(pubkey).read_bytes())
            try:key.verify(Path(str(path)+'.sig').read_bytes(),actual)
            except InvalidSignature as error:raise ValueError('TEST source signature failed') from error
            if actual!=raw or json.loads(Path(str(path)+'.manifest.json').read_bytes())!=document:
                raise ValueError('TEST exact source/root/manifest stub differs')
            if (selected,version,channel)!=(target,'0.10.0','beta'):
                raise ValueError('TEST exact target/version differs')
            return {'schema':bm.SCHEMA,'board_target':target,'image_path':str(path),
                'image_bytes':len(actual),'image_sha256':hashlib.sha256(actual).hexdigest(),
                'version':version,'channel':channel,'hardware_recipe':'board-default','data_uuid':IDENTITY,
                'runtime':{'TEST':'actual root reader explicitly stubbed'},'runtime_manifest':{'TEST':'stubbed'},
                'daemon_selection':{'TEST':'signed source owns bundled daemon'} if policy else None,
                'qualified_full_candidate':True,'release_authentication_verified':True}
        monkeypatch.setattr(bm,'validate_bm1396_image',reader)
        return {'image':image,'snapshot':snapshot,'used_data':used,'output':jobs/'updated',
                'values':values,'pins':pins,'target':target}
    return make


def request(case):
    return {'board_target':case['target'],'action':'update','image':case['image'],
            'current_image':case['snapshot'],'output':case['output'],'release_version':'0.10.0'}


@pytest.mark.parametrize('target',bm.TARGETS)
def test_signed_bm_update_keeps_every_data_byte_and_old_card(authored,target,monkeypatch):
    case=authored(target)
    monkeypatch.setattr(update,'_retire_override',lambda *a:pytest.fail('BM data retirement forbidden'))
    plan=journey.plan_native_sd(**request(case));assert not case['output'].exists()
    assert plan['inspection']['update_profile']==media.PRESERVED_PROFILE
    result=journey.execute_native_sd(plan);assert result['publication']['accepted']
    image=Path(result['output_image']);raw=image.read_bytes()
    assert raw[:OFFSET]==case['image'].read_bytes()[:OFFSET]
    assert raw[OFFSET:]==case['used_data']
    assert result['data_preserved_byte_exact'] and result['old_card_preserved_as_fallback']
    assert result['tool_runs']==[] and not result['managed_prior_override_archived']
    assert not Path(str(image)+media.BACKUP_SUFFIX).exists()
    checked=install.inspect_current_sd_install(image,target,version='0.10.0')
    assert checked['source_release_schema']==bm.SCHEMA
    assert checked['operator_data_publisher_authenticated'] is False
    fs,report,names=media.data_reader(raw[OFFSET:],IDENTITY,target=target)
    for name,body in case['values'].items():assert fs.content(names[name.encode()]['inode'])[1]==body
    assert all(media.pin(Path(name).read_bytes())==pin for name,pin in case['pins'].items())
    with pytest.raises(ValueError):journey.execute_native_sd(plan)


@pytest.mark.parametrize('target',bm.TARGETS)
def test_bm_update_rejects_unknown_root_policy_without_archiving_or_output(authored,target):
    case=authored(target,policy=False)
    with pytest.raises(ValueError,match='audited authenticated bundled-daemon'):
        journey.plan_native_sd(**request(case))
    assert not case['output'].exists()


@pytest.mark.parametrize('fault',['pending','compat'])
def test_pending_recovery_and_active_shell_compat_are_preserved_for_recovery(authored,fault):
    case=authored('am2-s17e',pending=fault=='pending',compat=b'DAEMON=/data/dcentrald\n' if fault=='compat' else None)
    with pytest.raises(ValueError,match='pending persistent-deploy|inert retained compatibility'):
        journey.plan_native_sd(**request(case))
    assert not case['output'].exists()
    assert all(media.pin(Path(name).read_bytes())==pin for name,pin in case['pins'].items())


def test_reconstructed_source_and_retained_data_have_separate_tamper_checks(authored):
    case=authored('am2-s17e');result=journey.execute_native_sd(journey.plan_native_sd(**request(case)))
    image=Path(result['output_image']);original=image.read_bytes()
    for offset in [10000,OFFSET+1024+120]:
        with image.open('r+b') as f:f.seek(offset);f.write(bytes([original[offset]^1]))
        with pytest.raises(ValueError):install.inspect_current_sd_install(image,'am2-s17e',version='0.10.0')
        image.write_bytes(original)
    template=Path(str(image)+media.TEMPLATE_SUFFIX);before=template.read_bytes();template.write_bytes(before+b'\0')
    with pytest.raises(ValueError):install.inspect_current_sd_install(image,'am2-s17e',version='0.10.0')
    template.write_bytes(before)
    with pytest.raises(ValueError):install.inspect_current_sd_install(image,'am2-t17e',version='0.10.0')


def test_used_snapshot_mbr_mismatch_never_discards_extra_partitions(authored):
    case=authored('am2-t17e')
    with case['snapshot'].open('r+b') as f:f.seek(446);f.write(b'\x01')
    with pytest.raises(ValueError,match='matching MBR/data geometry'):
        journey.plan_native_sd(**request(case))
    assert not case['output'].exists()
