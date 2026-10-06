"""Execute the actual writer's shell guard with local, modeled device reads."""

import asyncio
import json
from pathlib import Path
import shlex
import shutil
import subprocess

import pytest

from dcent_toolbox.core.amlogic_window_geometry import SIX_MTD_ROWS, six_mtd_write_guard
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


def run_shell(command, proc_mtd=SIX, changed_sysfs=None):
    bash = Path('C:/Program Files/Git/bin/bash.exe')
    executable = str(bash) if bash.is_file() else shutil.which('bash')
    assert executable, 'bash is required to execute the real geometry guard'
    values = {'/proc/mtd': proc_mtd}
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
        'flash_erase() { echo ERASE; }\nnandwrite() { echo WRITE; }\n'
        + command.replace('[ -c /dev/mtd5 ]', '[ -c /dev/null ]') + '\n'
    )
    return subprocess.run([executable, '-s'], input=script, text=True,
                          capture_output=True, timeout=15, check=False)


def test_exact_six_mtd_guard_allows_its_own_window():
    result = run_shell(six_mtd_write_guard() + ' && echo ADMITTED')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'ADMITTED'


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
@pytest.mark.parametrize('map_text', [SIX, SEVEN])
def test_actual_flash_and_restore_recheck_geometry_at_erase(monkeypatch, tmp_path,
                                                         operation, map_text):
    image = tmp_path / 'candidate.uimage'
    image.write_bytes(b'candidate')
    (tmp_path / 'backup.uimage').write_bytes(b'backup')
    (tmp_path / 'manifest.json').write_text(json.dumps({'fixture': True}), encoding='utf-8')
    seen = []

    async def auth(*args):
        return 'root', 'test'

    async def upload(*args, **kwargs):
        return True

    async def command(ip, user, password, command, **kwargs):
        if 'flash_erase' in command:
            result = run_shell(command, map_text)
            seen.append(result.stdout)
            # Match the retained transport: stdout alone, even on nonzero exit.
            return result.stdout
        return ''

    async def download(ip, user, password, remote, destination, **kwargs):
        source = image if operation == 'write' else tmp_path / 'backup.uimage'
        Path(destination).write_bytes(source.read_bytes())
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
    if map_text == SIX:
        assert result['match'] is True
        assert seen[0].splitlines() == ['ERASE', 'WRITE', fb._AMLOGIC_FLASH_OK_SENTINEL]
    else:
        assert result is None
        assert seen == ['']  # No erase, write, success sentinel or readback.
        assert not (tmp_path / f'{operation}_readback.uimage').exists()
