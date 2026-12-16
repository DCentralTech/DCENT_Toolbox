"""Run the exact G1 persistence fence with ordinary filesystem/mount adapters.

No mount syscall, NAND open or environment store occurs. Directory swaps model
mount/unmount while real inodes, modes, links, byte counts, SHA and production
mount-table parsing execute under dash and ash. Kernel UBIFS is a separate VM
qualification boundary.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

import pytest

from dcent_toolbox.core import stage1_builder as stage
from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace
from dcent_toolbox.core.uboot_env import S9_PARTITION_RECOVERY, S9_FIRST_INSTALL_RECOVERY_FIT_SHA256

SHELLS = [["/bin/dash"]] + ([[shutil.which("busybox"), "ash"]] if shutil.which("busybox") else [])
pytestmark = pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() != 0, reason="real root metadata and private non-MTD char node")
INTENT = b'{"schema_version":1,"origin":"stock","TEST_ONLY":"literal A=B"}\n'
DIGEST = hashlib.sha256(INTENT).hexdigest()
MODEL = r'''
import json,os,pathlib,shutil,sys
root=pathlib.Path(os.environ['CASE']);mode,*args=sys.argv[1:];fault=os.environ['FAULT']
point=root/'payload/intent-mount';saved=root/'payload/underlying-point';volume=root/'volume'
trace=root/'trace'
with trace.open('a') as out:out.write(json.dumps([mode,*args])+'\n')
if mode=='mount':
    count=root/'mount-count';n=int(count.read_text())+1 if count.exists() else 1;count.write_text(str(n))
    ro='-o' in args
    assert args==(['-t','ubifs','-o','ro','ubi0:rootfs_data',str(point)] if ro else ['-t','ubifs','ubi0:rootfs_data',str(point)])
    if fault==('ro-mount' if ro else 'rw-mount'):sys.exit(5)
    point.rename(saved);volume.rename(point)
    source='foreign:volume' if fault=='foreign-source' else 'ubi0:rootfs_data'
    options='ro' if ro else 'rw'
    (root/'mounts').write_text(source+' '+str(point)+' ubifs '+options+',relatime 0 0\n')
    if fault=='identity':(root/'sys/ubi0_2/name').write_text('foreign\n')
    if ro and fault=='ro-corruption':
        path=point/'dcent/install_intent.json';data=path.read_bytes();path.write_bytes(bytes([data[0]^1])+data[1:])
elif mode=='umount':
    assert args==[str(point)]
    ro=' ubifs ro,' in (root/'mounts').read_text()
    if fault==('ro-unmount' if ro else 'rw-unmount'):sys.exit(6)
    if fault=='false-unmount':sys.exit(0)
    point.rename(volume);saved.rename(point);(root/'mounts').write_text('')
    if fault=='point-replaced':point.rename(root/'retained-original-point');point.mkdir(mode=0o700)
elif mode=='cp':
    assert args==[str(root/'payload/install_intent.json'),str(point/'dcent/install_intent.json')]
    if fault=='copy':sys.exit(7)
    shutil.copyfile(*args);path=pathlib.Path(args[-1])
    if fault=='rw-corruption':
        data=path.read_bytes();path.write_bytes(bytes([data[0]^1])+data[1:])
    elif fault=='symlink':path.rename(root/'outside-intent');path.symlink_to(root/'outside-intent')
    elif fault=='hardlink':os.link(path,root/'outside-intent')
elif mode=='sync':
    assert not args
    if fault=='sync':sys.exit(8)
else:raise AssertionError(mode)
'''


def execute(tmp_path, shell, fault=""):
    (tmp_path/'payload').mkdir(mode=0o700)
    (tmp_path/'payload/install_intent.json').write_bytes(INTENT)
    (tmp_path/'volume').mkdir(mode=0o755)
    (tmp_path/'dev').mkdir()
    os.mknod(tmp_path/'dev/ubi0_2', stat.S_IFCHR | 0o600, os.makedev(1, 3))
    for directory in ('ubi0', 'ubi0_2'):
        (tmp_path/'sys'/directory).mkdir(parents=True)
    for name, value in {'ubi0/mtd_num':'7', 'ubi0_2/name':'rootfs_data', 'ubi0_2/type':'dynamic',
                        'ubi0_2/corrupted':'0', 'ubi0_2/dev':'1:3'}.items():
        (tmp_path/'sys'/name).write_text(value+'\n')
    for control,path,value in [('rdev','ubi0_2/dev','1:5'),('wrongmtd','ubi0/mtd_num','8'),
                               ('corrupted','ubi0_2/corrupted','1')]:
        if fault==control:
            (tmp_path/'sys'/path).write_text(value+'\n')
    (tmp_path/'mounts').write_text('ubi0:rootfs_data /TEST_ONLY_borrower ubifs rw 0 0\n' if fault=='borrower' else '')
    (tmp_path/'model.py').write_text(MODEL)
    body = stage._PERSIST_INSTALL_INTENT_CARRIER.replace('{install_intent_sha256}', DIGEST)
    body = body.replace('/sys/class/ubi', str(tmp_path/'sys')).replace('/dev/ubi0_2', str(tmp_path/'dev/ubi0_2'))
    body = body.replace('/proc/self/mounts', str(tmp_path/'mounts'))
    adapter = '''set -eu
umask 077
error() { echo "REFUSED:$*" >&2; exit 1; }
stage() { :; }; progress() { :; }
mount() { "$PYTHON" "$CASE/model.py" mount "$@"; }
umount() { "$PYTHON" "$CASE/model.py" umount "$@"; }
cp() { "$PYTHON" "$CASE/model.py" cp "$@"; }
sync() { "$PYTHON" "$CASE/model.py" sync "$@"; }
'''
    result = subprocess.run(shell+['-c',adapter+body+'\nprintf "ENV_COMMIT_REACHABLE\\n"\n'],
                            env=os.environ|{'STAGING':str(tmp_path/'payload'),'CASE':str(tmp_path),
                                            'FAULT':fault,'PYTHON':sys.executable},
                            text=True,capture_output=True,timeout=15)
    trace=[json.loads(line) for line in (tmp_path/'trace').read_text().splitlines()] if (tmp_path/'trace').exists() else []
    return result,trace


@pytest.mark.parametrize('shell', SHELLS)
def test_only_rw_write_sync_clean_close_and_ro_readback_can_reach_env_commit(tmp_path,shell):
    result,trace=execute(tmp_path,shell)
    assert result.returncode==0,result.stdout+result.stderr
    assert [entry[0] for entry in trace]==['mount','cp','sync','umount','mount','umount']
    assert '-o' not in trace[0] and '-o' in trace[4]
    assert (tmp_path/'volume/dcent/install_intent.json').read_bytes()==INTENT
    assert not (tmp_path/'payload/intent-mount').exists()
    assert not (tmp_path/'mounts').read_text()
    assert result.stdout.index('READBACK_OK label=install-intent')<result.stdout.index('ENV_COMMIT_REACHABLE')


@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('fault', ['rdev','wrongmtd','corrupted','borrower','rw-mount','foreign-source','identity','copy','rw-corruption',
                                    'symlink','hardlink','sync','rw-unmount','false-unmount','point-replaced',
                                    'ro-mount','ro-corruption','ro-unmount'])
def test_every_mount_identity_copy_persistence_and_close_refusal_stops_before_env(tmp_path,shell,fault):
    result,trace=execute(tmp_path,shell,fault)
    assert result.returncode!=0,result.stdout
    assert 'REFUSED:' in result.stderr
    assert 'ENV_COMMIT_REACHABLE' not in result.stdout and 'READBACK_OK label=install-intent' not in result.stdout
    assert all(entry[1:]==[str(tmp_path/'payload/intent-mount')] for entry in trace if entry[0]=='umount')
    if fault in ('rdev','wrongmtd','corrupted','borrower','rw-mount','foreign-source','identity'):
        assert not any(entry[0] in ('cp','umount') for entry in trace)


def carrier_arguments():
    return dict(method=stage.InstallMethod.STOCK_PHASE2,rootfs_sha256='a'*64,kernel_sha256='b'*64,
                env_sha256='c'*64,has_kernel=True,has_uboot_env=True,nand_tool_sha256='d'*64,
                env_source={'test':'source'},env_updates={'dcent_s9_first_install_recovery':S9_PARTITION_RECOVERY,
                  'dcent_s9_recovery_fit_expected_sha256':S9_FIRST_INSTALL_RECOVERY_FIT_SHA256},
                carrier_workspace=CarrierWorkspace('a'*32,13,100,101,102,103,'01234567-89ab-cdef-0123-456789abcdef'))


@pytest.mark.parametrize('enabled,digest',[(False,None),(True,None),(True,'bad'),(False,DIGEST)])
def test_carrier_author_requires_source_intent_presence_and_authentication(enabled,digest):
    with pytest.raises(ValueError,match='authenticated persistent install metadata'):
        stage.build_stage1(**carrier_arguments(),has_install_intent=enabled,install_intent_sha256=digest)


def test_carrier_persistence_fence_precedes_final_env_and_custody_release():
    script=stage.build_stage1(**carrier_arguments(),has_install_intent=True,install_intent_sha256=DIGEST)
    assert script.index('G1 owned ro unmount failed')<script.index('stage "flash_final_env"')<script.rindex('carrier_release_success\n')
    assert 'DCENT_WARNING:failed to mount rootfs_data for install intent' not in script


@pytest.mark.parametrize('method',[stage.InstallMethod.UBI_REPLACE,stage.InstallMethod.UBI_CREATE,
                                   stage.InstallMethod.UBI_CREATE_INACTIVE,stage.InstallMethod.SYSUPGRADE])
def test_historical_optional_persistence_routes_keep_their_own_template(method):
    script=stage.build_stage1(method,'a'*64,has_install_intent=True,install_intent_sha256=DIGEST,has_uboot_env=False)
    assert 'G1 owned ro unmount failed' not in script
    qualifier='inactive ' if method==stage.InstallMethod.SYSUPGRADE else ''
    assert f'DCENT_WARNING:failed to mount {qualifier}rootfs_data for install intent' in script
