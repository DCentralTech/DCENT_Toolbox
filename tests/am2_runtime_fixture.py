# SPDX-License-Identifier: GPL-3.0-only
"""One real compiler ELF and XZ SquashFS for all AM2 executor fault cases.

Callers run under the shared outer heavy lock. Keys are throwaway fixtures;
no production verifier or trust-key checks are replaced.
"""
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization


@pytest.fixture(scope="session")
def am2_signed_rootfs(tmp_path_factory):
    scripts = Path(__file__).resolve().parents[2] / "dcentos/scripts"
    sys.path.insert(0, str(scripts))
    from test_runtime_image_manifest import fixture
    import runtime_image_manifest as runtime
    directory = tmp_path_factory.mktemp("am2-actual-runtime")
    key_path, public_path, daemon = fixture(directory / "identity")
    root = directory / "root"
    for name in ("etc/dcentos", "usr/local/bin", "usr/share/dcentos"):
        (root / name).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(daemon, root / runtime.DAEMON)
    (root / runtime.SETTINGS_DEFAULT).write_bytes(b"[mining]\nenabled=false\n")
    runtime.prepare(root, "am2-s19j", "beta", "1.2.3", key_path, public_path)
    output = directory / "rootfs.squashfs"
    command = ["mksquashfs", str(root), str(output), "-noappend", "-all-root", "-no-xattrs",
               "-no-exports", "-comp", "xz", "-processors", "1", "-mkfs-time", "0"]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    return key, output.read_bytes()
