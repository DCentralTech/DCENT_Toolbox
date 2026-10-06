# SPDX-License-Identifier: GPL-3.0-only
"""Pure decoder/signature faults; real compiler ELF coverage stays in release tests."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import signed_runtime_image as runtime


def structural_elf(public, version="1.2.3", *, machine=40):
    """Explicit byte fixture for decoder tests, never an executable boot claim."""
    raw = bytearray(1024)
    raw[:16] = b"\x7fELF\x01\x01\x01" + bytes(9)
    struct.pack_into("<HHIIIIIHHHHHH", raw, 16, 2, machine, 1, 0x10000, 52, 768,
                     0, 52, 32, 1, 40, 3, 1)
    struct.pack_into("<IIIIIIII", raw, 52, 1, 0, 0x10000, 0x10000, 512, 512, 4, 4096)
    names = b"\0.shstrtab\0.dcent.runtime\0"
    raw[128:128 + len(names)] = names
    struct.pack_into("<10I", raw, 808, 1, 3, 0, 0, 128, len(names), 0, 0, 1, 0)
    struct.pack_into("<10I", raw, 848, 11, 1, 2, 0x10100, 256, 196, 0, 0, 1, 0)
    encoded = version.encode("ascii")
    raw[256:452] = (runtime.BUILD_PROFILE + bytes((1, 0, len(encoded), 0))
                    + public + encoded.ljust(128, b"\0"))
    return bytes(raw)


@pytest.fixture
def fixture():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    daemon = structural_elf(public)
    document = dict(manifest_profile=runtime.PROFILE, board_target="am2-s19j", channel="beta",
                    version="1.2.3", daemon_size=len(daemon),
                    daemon_sha256=hashlib.sha256(daemon).hexdigest(), hardware_recipe="board-default")
    return key, public, daemon, document


def verify(fixture, **changes):
    key, public, daemon, document = fixture
    raw = json.dumps(document, separators=(",", ":")).encode()
    arguments = dict(daemon=daemon, manifest=raw, signature=key.sign(raw), trusted_key=public,
                     board="am2-s19j", channel="beta", version="1.2.3", hardware_recipe="board-default")
    arguments.update(changes)
    return runtime.verify(**arguments)


def test_legacy_and_signed_default_positive_require_actual_bound_bytes(fixture):
    assert "settings_default_sha256" not in verify(fixture)
    content = b"[mining]\nenabled=false\n"
    fixture[3]["settings_default_sha256"] = runtime.settings_default_digest(content)
    assert verify(fixture, settings_default=content)["settings_default_sha256"] == hashlib.sha256(content).hexdigest()
    for wrong in (None, content + b"# drift\n"):
        with pytest.raises(runtime.ManifestError, match="default digest"):
            verify(fixture, settings_default=wrong)


@pytest.mark.parametrize("value", [None, True, 42, [], {}, "A" * 64, "a" * 63, "g" * 64])
def test_optional_digest_rejects_wrong_type_and_noncanonical_hex(fixture, value):
    fixture[3]["settings_default_sha256"] = value
    with pytest.raises(runtime.ManifestError, match="default digest"):
        verify(fixture)


@pytest.mark.parametrize("content", [b"", b"[mining]\nenabled=true\n", b"[mining]\nenabled=0\n",
                                   b"[mining]\n", b"mining=false\n", b"\xff"])
def test_even_signed_default_requires_explicit_idle_toml(fixture, content):
    fixture[3]["settings_default_sha256"] = hashlib.sha256(content).hexdigest()
    with pytest.raises(runtime.ManifestError, match="default"):
        verify(fixture, settings_default=content)


def test_duplicate_optional_field_is_refused_before_signature(fixture):
    raw = json.dumps(fixture[3]).encode()[:-1] + b',"settings_default_sha256":"' + b"a" * 64 + b'","settings_default_sha256":"' + b"a" * 64 + b'"}'
    with pytest.raises(runtime.ManifestError, match="duplicate"):
        verify(fixture, manifest=raw, signature=fixture[0].sign(raw))


@pytest.mark.parametrize("changes", [{"board": "am2-s19pro"}, {"version": "1.2.4"},
                                    {"channel": "stable"}, {"hardware_recipe": "am2-s19j-xil25-loki"},
                                    {"signature": bytes(64)}, {"trusted_key": bytes(32)},
                                    {"daemon": b"signed metadata is not an ELF"}])
def test_actual_identity_join_refuses_mismatches(fixture, changes):
    with pytest.raises(runtime.ManifestError):
        verify(fixture, **changes)


@pytest.mark.parametrize("offset,value", [(52 + 24, 6), (848 + 8, 3), (289, 1), (292, 1), (324, 88)])
def test_newly_signed_mutated_elf_still_requires_immutable_compiled_identity(fixture, offset, value):
    daemon = bytearray(fixture[2]); daemon[offset] = value
    fixture[3]["daemon_sha256"] = hashlib.sha256(daemon).hexdigest()
    with pytest.raises(runtime.ManifestError):
        verify(fixture, daemon=bytes(daemon))


def test_required_file_set_adds_only_signed_default_and_rejects_missing_or_extra(fixture):
    key, public, daemon, document = fixture
    content = b"[mining]\nenabled=false\n"
    document["settings_default_sha256"] = hashlib.sha256(content).hexdigest()
    raw = json.dumps(document).encode()
    files = {runtime.MANIFEST: raw, runtime.SIGNATURE: key.sign(raw), runtime.DAEMON: daemon}
    with pytest.raises(runtime.ManifestError, match="file set"):
        runtime.verify_files(files, public, "am2-s19j", "beta", "1.2.3")

    files[runtime.SETTINGS_DEFAULT] = content
    assert runtime.verify_files(files, public, "am2-s19j", "beta", "1.2.3") == document
    files["etc/foreign"] = b"no authority"
    with pytest.raises(runtime.ManifestError, match="file set"):
        runtime.verify_files(files, public, "am2-s19j", "beta", "1.2.3")


def test_actual_wheel_installs_and_verifies_offline_without_release_scripts(tmp_path, fixture):
    project = Path(__file__).resolve().parents[1]
    source = tmp_path / "wheel-source"
    source.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE", "MANIFEST.in"):
        shutil.copyfile(project / name, source / name)
    shutil.copytree(project / "src", source / "src",
                    ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "*.pyc"))
    wheels, installed = tmp_path / "wheels", tmp_path / "installed"
    environment = dict(os.environ, PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1")

    def run(*arguments):
        result = subprocess.run([sys.executable, "-I", *arguments], cwd=tmp_path,
                                env=environment, capture_output=True, text=True, timeout=90)
        assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
        return result.stdout

    run("-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "--no-index",
        "--wheel-dir", str(wheels), str(source))
    wheel, = wheels.glob("dcent_toolbox-*.whl")
    run("-m", "pip", "install", "--no-deps", "--no-index", "--target", str(installed), str(wheel))
    key, public, daemon, document = fixture
    raw = json.dumps(document).encode()
    (tmp_path / "daemon").write_bytes(daemon)
    (tmp_path / "manifest").write_bytes(raw)
    (tmp_path / "signature").write_bytes(key.sign(raw))
    code = (
        "import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
        "from dcent_toolbox.core import signed_runtime_image as runtime; "
        "assert Path(runtime.__file__).is_relative_to(Path(sys.argv[1])); "
        "assert 'release_train' not in sys.modules; "
        "assert runtime.verify(Path('daemon').read_bytes(), Path('manifest').read_bytes(), "
        "Path('signature').read_bytes(), bytes.fromhex(sys.argv[2]), 'am2-s19j', 'beta', '1.2.3')['version']=='1.2.3'; "
        "from dcent_toolbox.core import am2_first_install_executor, current_native_release; "
        "assert not any(name in sys.modules for name in ('release_train','release_runtime_exports','runtime_image_manifest')); "
        "print('installed wheel signed runtime verified without release scripts')"
    )
    assert "installed wheel signed runtime verified" in run("-c", code, str(installed), public.hex())
