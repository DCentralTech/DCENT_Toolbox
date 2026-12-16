"""Independent real ext4/TEST signatures; firmware boot/root explicitly stubbed.

Full authentic four-model carriers are qualified separately without these stubs.
"""
from pathlib import Path
import hashlib
import json
import shutil
import struct
import subprocess

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import bm1391_sd_media, c43_native_image
from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as author
from dcent_toolbox.core import current_native_release as current
from dcent_toolbox.core import native_sd_journey as journey
from dcent_toolbox.core import retained_stock_zynq_sd_data as profiles
from dcent_toolbox.core.retained_bm1396_sd_data import RetainedBm1396Data

TARGETS=sorted(profiles.TARGETS)
REPRESENTATIVES=['am1-s15','am1-s9se']
OFFSET=2*1024**2


def model(target):
    owner=bm1391_sd_media if target in bm1391_sd_media.TARGETS else c43_native_image
    return owner.DATA_UUIDS[target],('DCENT_BM1391_DT' if owner is bm1391_sd_media else 'DCENT_C43_DATA')


def make_data(path,target):
    if not all(shutil.which(tool) for tool in ['mke2fs','debugfs']):
        pytest.skip('ordinary-file ext4 fixture tools required')
    identity,label=model(target)
    with path.open('wb') as f:f.truncate(media.DATA_BYTES)
    subprocess.run(['mke2fs','-q','-F','-t','ext4','-b','4096','-I','256','-N','16384','-m','5',
        '-U',identity,'-L',label,'-O',
        'none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,flex_bg,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize',
        '-G','16','-E','lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed='+identity,
        str(path)],check=True,capture_output=True,timeout=30)
    return path.read_bytes()


@pytest.mark.parametrize('target',REPRESENTATIVES)
def test_family_labels_are_selected_by_exact_target_without_input_relabeling(tmp_path,target):
    raw=make_data(tmp_path/'data.ext4',target);identity,_label=model(target)
    fs=profiles.reader_for_target(target)(raw,identity)
    assert fs.inspect()['namespace_and_allocations_verified']
    assert fs.raw is raw
    with pytest.raises(ValueError):RetainedBm1396Data(raw,identity)
    wrong=profiles.RetainedC43Data if target=='am1-s15' else profiles.RetainedBm1391Data
    with pytest.raises(ValueError):wrong(raw,identity)
    with pytest.raises(ValueError):profiles.reader_for_target('am1-s9')
    assert profiles.TARGETS==frozenset(bm1391_sd_media.TARGETS)|c43_native_image.TARGETS


@pytest.fixture
def case(tmp_path,monkeypatch):
    # Publicly reproducible TEST seed; no vendor/release private key is used.
    private=Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public=private.public_key()
    monkeypatch.setattr(install,'_load_release_pubkey_bytes',lambda:public.public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw))

    def make(target,*,policy=True,pending=False,compat=None):
        for name in ['source','prior','jobs']:(tmp_path/name).mkdir(mode=0o700)
        identity,_label=model(target);data=tmp_path/'prior/data.ext4';pristine=make_data(data,target)
        prefix=bytearray(OFFSET);parts=((2048,1024,0x0c),(3072,1024,0x83),(4096,131072,0x83))
        for i,(start,count,kind) in enumerate(parts):
            struct.pack_into('<B3sB3sII',prefix,446+i*16,128 if not i else 0,
                             b'\xfe\xff\xff',kind,b'\xfe\xff\xff',start,count)
        prefix[510:512]=b'\x55\xaa';raw=bytes(prefix)+pristine;image=tmp_path/'source/release.img';image.write_bytes(raw)
        document={'schema':current.SCHEMA,'board_target':target,'image':image.name,
                  'partitions':[list(p) for p in parts],'artifacts':{'data.ext4':media.pin(pristine)}}
        Path(str(image)+'.manifest.json').write_bytes(media.encoded(document))
        Path(str(image)+'.sig').write_bytes(private.sign(raw))
        Path(str(image)+'.runtime-image.json').write_bytes(b'TEST stubbed firmware runtime')
        Path(str(image)+'.runtime-image.sig').write_bytes(b'R'*64)
        values={'dcentrald.toml':b'# TEST retained config\n[mining]\nenabled=false\n',
                'dcentrald':b'TEST retained inert prior runtime\x00\xff','operator-history':b'owned prior history'}
        if compat is not None:values['dcentos-compat']=compat
        for i,(name,body) in enumerate(values.items()):
            value=tmp_path/('fixture'+str(i));value.write_bytes(body)
            subprocess.run(['debugfs','-w','-R','write '+str(value)+' /'+name,str(data)],check=True,capture_output=True,timeout=30)
        if pending:
            for name in ['/.dcent-deploy-recovery','/.dcent-deploy-recovery/.deploy-lease']:
                subprocess.run(['debugfs','-w','-R','mkdir '+name,str(data)],check=True,capture_output=True,timeout=30)
        used=data.read_bytes();old_prefix=bytearray(prefix);old_prefix[10000]^=1
        prior=tmp_path/'prior/card.img';prior.write_bytes(bytes(old_prefix)+used+b'\0'*4096)

        def reader(path,actual_target,*,version,channel,pubkey,**kwargs):
            body=Path(path).read_bytes();key=serialization.load_pem_public_key(Path(pubkey).read_bytes())
            try:key.verify(Path(str(path)+'.sig').read_bytes(),body)
            except InvalidSignature as error:raise ValueError('TEST actual source signature failed') from error
            if body!=raw or json.loads(Path(str(path)+'.manifest.json').read_bytes())!=document:
                raise ValueError('TEST source/root/manifest stub mismatch')
            if (actual_target,version,channel)!=(target,'0.9.0','beta'):
                raise ValueError('TEST exact model/version mismatch')
            return {'schema':current.SCHEMA,'board_target':target,'image_path':str(path),
                'image_sha256':media.pin(body)['sha256'],'image_bytes':len(body),'version':version,'channel':channel,
                'hardware_recipe':'board-default','data_uuid':identity,'runtime':{'TEST':'stubbed root'},
                'runtime_manifest':{'TEST':'stubbed inner runtime'},'qualified_full_candidate':True,
                'release_authentication_verified':True,
                'daemon_selection':{'TEST':'authenticated source owns bundled runtime'} if policy else None}
        monkeypatch.setattr(current,'validate_current_native_release',reader)
        pins={str(p):media.pin(p.read_bytes()) for folder in ['source','prior'] for p in (tmp_path/folder).iterdir()}
        return {'target':target,'image':image,'prior':prior,'output':tmp_path/'jobs/prepared',
                'used':used,'values':values,'identity':identity,'pins':pins}
    return make


def request(c):
    return dict(board_target=c['target'],action='update',image=c['image'],current_image=c['prior'],
                output=c['output'],release_version='0.9.0')


@pytest.mark.parametrize('target',TARGETS)
def test_signed_exact_model_update_preserves_all_data_and_prior_runtime(case,target,monkeypatch):
    c=case(target);monkeypatch.setattr(author,'_retire_override',lambda *a:pytest.fail('16k family must preserve bytes'))
    plan=journey.plan_native_sd(**request(c));assert not c['output'].exists()
    result=journey.execute_native_sd(plan);image=Path(result['output_image']);raw=image.read_bytes()
    assert raw[OFFSET:]==c['used'] and raw[:OFFSET]==c['image'].read_bytes()[:OFFSET]
    assert result['data_preserved_byte_exact'] and result['old_card_preserved_as_fallback'] and result['tool_runs']==[]
    observed=install.inspect_current_sd_install(image,target,version='0.9.0')
    assert observed['operator_data_publisher_authenticated'] is False
    fs,_report,names=media.data_reader(raw[OFFSET:],c['identity'],target=target)
    for name,body in c['values'].items():assert fs.content(names[name.encode()]['inode'])[1]==body
    with pytest.raises(ValueError):
        install.inspect_current_sd_install(image,'am1-t15' if target!='am1-t15' else 'am1-s15',version='0.9.0')
    assert all(media.pin(Path(path).read_bytes())==pin for path,pin in c['pins'].items())


@pytest.mark.parametrize('target',REPRESENTATIVES)
@pytest.mark.parametrize('fault',['unknown-policy','pending','active-compat'])
def test_unqualified_state_never_archives_or_changes_prior_data(case,target,fault,monkeypatch):
    c=case(target,policy=fault!='unknown-policy',pending=fault=='pending',
           compat=b'DAEMON=/data/dcentrald\n' if fault=='active-compat' else None)
    monkeypatch.setattr(author,'_retire_override',lambda *a:pytest.fail('must not archive'))
    with pytest.raises(ValueError,match='audited authenticated|pending persistent-deploy'):
        journey.plan_native_sd(**request(c))
    assert not c['output'].exists()
    assert all(media.pin(Path(path).read_bytes())==pin for path,pin in c['pins'].items())


@pytest.mark.parametrize('target',REPRESENTATIVES)
def test_local_daemon_selection_claim_cannot_promote_unknown_or_changed_root(target):
    class Root:
        def read(self,*args):return b'#!/bin/sh\nDAEMON=/data/dcentrald\n'
    root_sha,_body_sha=current.BUNDLED_EXT2_SELECTION_ROOTS[target]
    assert current.bundled_daemon_selection(Root(),target,
        root_artifact={'bytes':134217728,'sha256':'0'*64}) is None
    assert current.bundled_daemon_selection(Root(),target,
        root_artifact={'bytes':134217728,'sha256':root_sha}) is None
