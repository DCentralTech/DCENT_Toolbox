"""Execute the actual writer's shell guard with local, modeled device reads."""

import asyncio
import json
from pathlib import Path
import shlex
import shutil
import subprocess

import pytest

from dcent_toolbox.core.amlogic_window_geometry import (
    ERASE_BYTES, SIX_MTD_ROWS, clean_amlogic_window_function, six_mtd_write_guard,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import firmware_backup as fb


SIX = 'dev: size erasesize name\n' + '\n'.join(
    f'mtd{i}: {size:08x} 00020000 "{name}"' for i, (name, size) in enumerate(SIX_MTD_ROWS)
)
SEVEN = '''dev: size erasesize name
mtd0: 00200000 00020000 "bootloader"
mtd1: 00800000 00020000 "tpl"
mtd2: 00200000 00020000 "misc"
mtd3: 01000000 00020000 "recovery"
mtd4: 02000000 00020000 "boot"
mtd5: 00500000 00020000 "config"
mtd6: 0b900000 00020000 "nvdata"'''


def mtdinfo_rows(bad=(), readonly=()):
    cells = []
    for block in range(SIX_MTD_ROWS[5][1] // ERASE_BYTES):
        text = f'{block}: {block * ERASE_BYTES:08x}'
        if block in readonly:
            text += ' RO'
        if block in bad:
            text += ' BAD'
        cells.append(text)
    return 'Bad blocks are allowed: true\nEraseblock map:\n' + '\n'.join(
        '  '.join(cells[i:i+4]) for i in range(0, len(cells), 4)
    )


def run_shell(command, proc_mtd=SIX, changed_sysfs=None, block_map=None):
    bash = Path('C:/Program Files/Git/bin/bash.exe')
    executable = str(bash) if bash.is_file() else shutil.which('bash')
    assert executable, 'bash is required to execute the real geometry guard'
    values = {
        '/proc/mtd': proc_mtd,
        '/sys/class/mtd/mtd5/bad_blocks': '0',
        '/sys/class/mtd/mtd5/writesize': '2048',
    }
    for index, (name, size) in enumerate(SIX_MTD_ROWS):
        for key, value in (('name', name), ('size', size), ('erasesize', 131072)):
            values[f'/sys/class/mtd/mtd{index}/{key}'] = str(value)
    values.update(changed_sysfs or {})
    cases = '\n'.join(
        f'{shlex.quote(path)}) printf "%s\\n" {shlex.quote(value)} ;;'
        for path, value in values.items()
    )
    # Only reads and named flash operations are modeled. The actual guard's
    # control flow, /proc parser, equality checks and && chain execute in bash.
    # /dev/null supplies a harmless real character node for that single check.
    script = (
        'cat() { case "$1" in\n' + cases + '\n*) return 1 ;; esac; }\n'
        f'mtdinfo() {{ printf "%s\\n" {shlex.quote(mtdinfo_rows() if block_map is None else block_map)}; }}\n'
        'flash_erase() { echo ERASE; }\n'
        + command.replace('[ -c /dev/mtd5 ]', '[ -c /dev/null ]') + '\n'
    )
    return subprocess.run([executable, '-s'], input=script, text=True,
                          capture_output=True, timeout=15, check=False)


def test_exact_six_mtd_guard_allows_its_own_window():
    result = run_shell(six_mtd_write_guard() + ' && echo ADMITTED')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'ADMITTED'


@pytest.mark.parametrize('bad,readonly,reported,admitted', [
    ((647, 968), (), 2, True), ((648,), (), 1, False),
    ((967,), (), 1, False), ((), (648,), 0, False), ((647,), (), 2, False),
])
def test_eraseblock_guard_limits_admission_to_the_window(bad, readonly, reported, admitted):
    result = run_shell(clean_amlogic_window_function() + 'dcent_clean_amlogic_window',
                       block_map=mtdinfo_rows(bad, readonly),
                       changed_sysfs={'/sys/class/mtd/mtd5/bad_blocks': str(reported)})
    assert (result.returncode == 0) is admitted


def test_eraseblock_guard_rejects_incomplete_map():
    partial = '\n'.join(mtdinfo_rows().splitlines()[:-1])
    assert run_shell(clean_amlogic_window_function() + 'dcent_clean_amlogic_window',
                     block_map=partial).returncode != 0


@pytest.mark.parametrize('map_text', [
    SEVEN, SIX + '\nmtd6: 00020000 00020000 "extra"',
    SIX.replace('09900000', '09a00000'), SIX.replace('"system"', '"nvdata"'),
    SIX.replace('00020000', '00040000'), '\n'.join(SIX.splitlines()[:-1]),
    '\n'.join(reversed(SIX.splitlines())), SIX + '\nmalformed', '',
])
def test_six_mtd_guard_refuses_changed_or_seven_partition_layout(map_text):
    result = run_shell(six_mtd_write_guard() + ' && echo ADMITTED', map_text)
    assert result.returncode != 0
    assert 'ADMITTED' not in result.stdout


@pytest.mark.parametrize('attribute,value', [('name', 'config'), ('size', '5242880'),
                                             ('erasesize', '65536'), ('size', '')])
def test_live_sysfs_must_agree_with_proc_mtd(attribute, value):
    result = run_shell(six_mtd_write_guard() + ' && echo ADMITTED',
                       changed_sysfs={f'/sys/class/mtd/mtd5/{attribute}': value})
    assert result.returncode != 0
    assert 'ADMITTED' not in result.stdout


@pytest.mark.parametrize('operation', ['write', 'restore'])
@pytest.mark.parametrize('map_text,mode', [(SIX, 'complete'), (SEVEN, 'complete'), (SIX, 'short')])
def test_actual_flash_and_restore_recheck_geometry_at_erase(monkeypatch, tmp_path,
                                                         operation, map_text, mode):
    image = tmp_path / 'candidate.uimage'
    image.write_bytes(b'candidate')
    (tmp_path / 'backup.uimage').write_bytes(b'backup')
    (tmp_path / 'manifest.json').write_text(json.dumps({'fixture': True}), encoding='utf-8')
    staged = tmp_path / 'staged.uimage'
    backing = tmp_path / 'mtd.ordinary'
    offset = int(fb.AMLOGIC_ROOTFS_OFFSET_HEX, 16)
    payload = image.read_bytes() if operation == 'write' else b'backup'
    with backing.open('wb') as target:
        target.seek(offset - 1)
        target.write(b'L' + b'!' * 2048 + b'R')
    uploaded = []
    seen = []

    async def auth(*args):
        return 'root', 'test'

    async def upload(ip, user, password, source, remote, **kwargs):
        staged.write_bytes(Path(source).read_bytes())
        uploaded.append(remote)
        return True

    async def command(ip, user, password, command, **kwargs):
        if command.startswith('df -Pk /tmp'):
            # F-05 staging preflight (plenty free in the harness).
            return ('Filesystem           1K-blocks      Used Available Use% Mounted on\n'
                    '/tmp                  95232      16384     78848  17% /tmp\n')
        if 'flash_erase' in command and fb.AMLOGIC_RECOVERY_FLAG_OFFSET_HEX in command:
            return f'{fb._AMLOGIC_ARM_OK_SENTINEL}\n'
        if 'flash_erase' in command:
            assert 'nandwrite -p -s ' in command
            assert 'dd if=' not in command
            mapped = command.replace(uploaded[0], '"$owned_stage"')
            nandwrite_mock = (
                'nandwrite() { '
                'if [ "$1" != "-p" ] || [ "$2" != "-s" ]; then return 19; fi; '
                f'if [ {shlex.quote(mode)} = short ]; then return 1; fi; '
                f'python3 -c "import sys; d=open(sys.argv[1],\'rb\').read(); '
                f'p=d.ljust((len(d)+2047)//2048*2048, b\'\\xff\'); '
                f'f=open(sys.argv[2],\'r+b\'); f.seek({offset}); f.write(p); f.close()" '
                '"$5" ' + shlex.quote(backing.as_posix()) + '; }\n'
            )
            result = run_shell(f'owned_stage={shlex.quote(staged.as_posix())}\n{nandwrite_mock}{mapped}', map_text)
            seen.append(result.stdout)
            # Match the retained transport: stdout alone, even on nonzero exit.
            return result.stdout
        if 'nanddump' in command:
            return fb._AMLOGIC_DUMP_OK_SENTINEL + ' 2048\n'
        return ''

    async def download(ip, user, password, remote, destination, **kwargs):
        source = image if operation == 'write' else tmp_path / 'backup.uimage'
        Path(destination).write_bytes(source.read_bytes().ljust(2048, b'\xff'))
        return True

    monkeypatch.setattr(fb, '_resolve_ssh_auth', auth)
    monkeypatch.setattr(fb, 'ssh_upload', upload)
    monkeypatch.setattr(fb, 'ssh_command', command)
    monkeypatch.setattr(fb, 'ssh_download', download)
    miner = Miner(ip='192.0.2.1', model='S19j Pro')
    pending = (fb.write_amlogic_rootfs_window(miner, image, tmp_path) if operation == 'write'
               else fb.restore_amlogic_rootfs_window(miner, tmp_path))
    result = asyncio.run(pending)
    assert len(seen) == 1
    assert not staged.exists()
    with backing.open('rb') as target:
        target.seek(offset - 1)
        recorded = target.read()
    if map_text == SIX and mode == 'complete':
        assert result['match'] is True
        assert seen[0].splitlines() == ['ERASE', fb._AMLOGIC_FLASH_OK_SENTINEL]
        assert recorded == b'L' + payload.ljust(2048, b'\xff') + b'R'
    else:
        assert result is None
        assert seen == ['ERASE\n' if mode == 'short' else '']
        assert recorded == b'L' + b'!' * 2048 + b'R'
        assert not (tmp_path / f'{operation}_readback.uimage').exists()
        assert not (tmp_path / f'{operation}_manifest.json').exists()
