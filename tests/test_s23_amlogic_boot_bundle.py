# SPDX-License-Identifier: GPL-3.0-only

from hashlib import sha256
import shutil
import subprocess

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from dcent_toolbox.core import s23_amlogic_boot_bundle as bundle
from dcent_toolbox.core.flattened_device_tree import parse_fdt
from dcent_toolbox.core.s23_hydro_model_media import PROFILES


def _control(tmp_path, key, hint, *, policy="conf", stdout="serial0", rng=32):
    numbers = key.public_numbers()
    terms = {
        "modulus": numbers.n.to_bytes(256, "big"),
        "exponent": numbers.e.to_bytes(8, "big"),
        "r-squared": pow(2, 4096, numbers.n).to_bytes(256, "big"),
        "n0-inverse": (-pow(numbers.n, -1, 1 << 32) % (1 << 32)).to_bytes(4, "big"),
    }
    fields = "\n".join(f"rsa,{name} = [{value.hex(' ')}];" for name, value in terms.items())
    source = tmp_path / "control.dts"
    source.write_text(f'''/dts-v1/;
/ {{
    compatible = "linux,dummy-virt";
    chosen {{
        stdout-path = "{stdout}";
        rng-seed = [{bytes(rng).hex(' ')}];
        kaslr-seed = [01 23 45 67 89 ab cd ef];
    }};
    signature {{
        key-{hint} {{
            required = "{policy}";
            algo = "sha256,rsa2048";
            key-name-hint = "{hint}";
            rsa,num-bits = <2048>;
            {fields}
        }};
    }};
}};
''')
    compiler = shutil.which("dtc")
    if compiler is None:
        pytest.skip("device tree compiler unavailable")
    return subprocess.run([compiler, "-I", "dts", "-O", "dtb", str(source)], check=True, capture_output=True).stdout


@pytest.mark.parametrize("target", ["amlogic-s23", "amlogic-u3s23h"])
def test_model_boot_assets_bind_exact_required_key_and_board(tmp_path, monkeypatch, target):
    profile = PROFILES[target]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    public_bytes = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    control = _control(tmp_path, key, profile.key)
    loader = b"qualified model loader"
    monkeypatch.setattr(bundle, "_LOADER", {"bytes": len(loader), "sha256": sha256(loader).hexdigest()})
    monkeypatch.setattr(bundle, "_BASE_CONTROL_SHA256", bundle._base_control_digest(parse_fdt(control)))

    bundle._verify_boot_assets(loader, control, public_bytes, profile)
    with pytest.raises(ValueError, match="Pinned upstream ARM64 QEMU U-Boot"):
        bundle._verify_boot_assets(b"x" + loader[1:], control, public_bytes, profile)
    with pytest.raises(ValueError, match="modulus differs"):
        bundle._verify_boot_assets(loader, _control(tmp_path, other_key, profile.key), public_bytes, profile)
    with pytest.raises(ValueError, match="must require the exact RSA-2048 FIT configuration key"):
        weak_policy = _control(tmp_path, key, profile.key, policy="image")
        bundle._verify_boot_assets(loader, weak_policy, public_bytes, profile)
    with pytest.raises(ValueError, match="Control DTB differs"):
        moved_console = _control(tmp_path, key, profile.key, stdout="serial1")
        bundle._verify_boot_assets(loader, moved_console, public_bytes, profile)
    with pytest.raises(ValueError, match="Control DTB differs"):
        truncated_seed = _control(tmp_path, key, profile.key, rng=31)
        bundle._verify_boot_assets(loader, truncated_seed, public_bytes, profile)


@pytest.mark.skipif(not bundle.ordinary._backend_available(), reason="Linux anchored-file backend")
def test_bundle_resume_preserves_prefix_inodes_and_refuses_crossed_bytes(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    roles = {
        bundle.CARD: b"card" + bytes(10000),
        bundle.layout.LOADER_NAME: b"verified model loader",
        bundle.layout.CONTROL_NAME: b"exact model control tree",
    }
    report = {"files": {name: {"bytes": len(body), "sha256": sha256(body).hexdigest()} for name, body in roles.items()}}
    files = {**roles, bundle.RECEIPT: bundle.ordinary._encoded(report)}
    for name, body in files.items():
        (source / name).write_bytes(body)

    def observe(*_args):
        return report, roles[bundle.layout.LOADER_NAME], roles[bundle.layout.CONTROL_NAME]

    monkeypatch.setattr(bundle, "_observe", observe)
    output = tmp_path / "backup"
    fresh = bundle.copy_boot_bundle("amlogic-s23", source, None, output)
    assert fresh["logical_bytes_written"] == sum(map(len, files.values()))
    prefixes = {bundle.CARD: 333, bundle.layout.CONTROL_NAME: 7, bundle.RECEIPT: 17}
    for name, size in prefixes.items():
        (output / name).write_bytes(files[name][:size])
    crossed = output / bundle.layout.CONTROL_NAME
    crossed.write_bytes(b"foreign")
    original = {name: ((output / name).stat().st_ino, (output / name).read_bytes()) for name in files}
    with pytest.raises(ValueError, match="differs from the authenticated prefix"):
        bundle.copy_boot_bundle("amlogic-s23", source, None, output, resume=True)
    assert {name: ((output / name).stat().st_ino, (output / name).read_bytes()) for name in files} == original

    crossed.write_bytes(files[crossed.name][:prefixes[crossed.name]])
    result = bundle.copy_boot_bundle("amlogic-s23", source, None, output, resume=True)
    assert result["retained_prefix_bytes"] == {**prefixes, bundle.layout.LOADER_NAME: len(roles[bundle.layout.LOADER_NAME])}
    assert result["receipt_sha256"] == fresh["receipt_sha256"]
    for name, body in files.items():
        assert (output / name).stat().st_ino == original[name][0]
        assert (output / name).read_bytes() == body
    assert bundle.copy_boot_bundle("amlogic-s23", source, None, output, resume=True)["logical_bytes_written"] == 0
