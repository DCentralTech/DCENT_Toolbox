"""Cross-platform provisioning admits reviewed pairs, not unsigned selfhashes."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest
from dcent_toolbox.core import s9_nand_tool as tool

def test_bundled_reviewed_writer_resolves_without_compiler(monkeypatch):
    monkeypatch.delenv('DCENT_S9_NAND_TOOL_BUNDLE',raising=False)
    monkeypatch.setattr(tool.shutil,'which',lambda _:None)
    payload=tool.resolve_tool()
    assert (hashlib.sha256(tool.SOURCE.read_bytes()).hexdigest(),hashlib.sha256(payload).hexdigest()) in tool.REVIEWED_BUILDS

def test_operator_selfauthored_manifest_cannot_admit_changed_static_elf(tmp_path):
    payload=bytearray(tool.resolve_tool());payload[-1]^=1
    (tmp_path/tool.NAME).write_bytes(payload)
    (tmp_path/'manifest.json').write_text(json.dumps({'schema':'dcent.s9-nand-window.v1',
        'source_sha256':hashlib.sha256(tool.SOURCE.read_bytes()).hexdigest(),
        'executable_sha256':hashlib.sha256(payload).hexdigest()}))
    with pytest.raises(ValueError,match='not been reviewed'):tool.resolve_tool(tmp_path)

def test_source_drift_invalidates_retained_bundle(monkeypatch,tmp_path):
    original=tool.SOURCE
    (tmp_path/'changed.c').write_bytes(original.read_bytes()+b'\n/* drift */\n')
    monkeypatch.setattr(tool,'SOURCE',tmp_path/'changed.c')
    with pytest.raises(ValueError,match='source/build receipt'):tool.verify_bundle(original.parent)

def test_actual_shipped_arm_binary_runs_without_dynamic_loader():
    if not shutil.which('qemu-arm'):pytest.skip('qemu-arm unavailable')
    r=subprocess.run(['qemu-arm',str(tool.SOURCE.parent/tool.NAME),'--version'],capture_output=True,text=True,timeout=5)
    assert r.returncode==0 and r.stdout=='dcent-s9-nand-window-v1\n' and not r.stderr

def test_fresh_controlled_build_has_same_reviewed_bytes(tmp_path):
    if not shutil.which('arm-linux-gnueabihf-gcc'):pytest.skip('crosscompiler unavailable')
    result=tool.build_bundle(tmp_path)
    # Repeatability on this qualified build host. A different compiler's
    # fresh output remains causal, but cannot become a trusted prebuilt merely
    # by copying its selfhash manifest to another host.
    assert result==tool.resolve_tool()
