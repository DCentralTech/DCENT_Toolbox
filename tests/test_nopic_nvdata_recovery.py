"""Exact image and recovery guest boundaries for saved NoPIC nvdata."""
import argparse
import base64
from hashlib import sha256
import json

import pytest

from dcent_toolbox.cli.commands import package
from dcent_toolbox.core import nopic_nvdata_recovery as recovery


def frame(body):
    return (f"DCENT_NV_FILE size={len(body)} sha256={sha256(body).hexdigest()}\r\n".encode()
            + base64.b64encode(body) + b"\r\nDCENT_NV_EOF\r\nDCENT_NV_DONE\r\n")


def test_guest_frame_requires_exact_bytes_and_terminal_readback():
    raw = b"[mining]\n# fixture credentials must stay opaque\n"
    assert recovery._guest_config(frame(raw)) == raw
    for bad in (frame(raw).replace(b"DONE", b"REFUSED"), frame(raw) * 2,
                frame(raw).replace(base64.b64encode(raw), base64.b64encode(raw[::-1])),
                frame(raw).replace(b"DCENT_NV_EOF", b"DCENT_NV_TRUNCATED")):
        with pytest.raises(ValueError, match="UBIFS"):
            recovery._guest_config(bad)


def test_nvdata_uses_complete_pin_before_guest_and_omits_only_erased_tail(tmp_path, monkeypatch):
    size = recovery.PEB_BYTES
    data = b"UBI#" + b"\xff" * (size - 4) + b"\x01" + b"\xff" * (2 * size - 1)
    source = tmp_path / "nvdata.bin"
    source.write_bytes(data)
    kernel = tmp_path / "guest-kernel"
    kernel.write_bytes(b"owned kernel fixture")
    runtime = tmp_path / "signed-runtime"
    expected_output = tmp_path / "export.toml"
    expected = dict(expected_target="am3-s19jproa", expected_image_sha256=sha256(data).hexdigest(),
                    guest_kernel=kernel, kernel_release="7.0.0-fixture", output=expected_output)
    monkeypatch.setattr(recovery, "NV_BYTES", 3 * size)
    monkeypatch.setattr(recovery.platform, "system", lambda: "Linux")
    monkeypatch.setattr(recovery.platform, "machine", lambda: "x86_64")
    observed = []

    def extract(work, snapshot, selected_kernel, release):
        observed.append(snapshot)
        assert work == snapshot.parent == selected_kernel.parent
        assert snapshot.read_bytes() == data[:2 * size]
        assert selected_kernel.read_bytes() == kernel.read_bytes()
        assert release == "7.0.0-fixture"
        return b"recovered configuration"

    def inspect(raw, selected_runtime, target, output):
        assert (raw, selected_runtime, target, output) == (
            b"recovered configuration", runtime, "am3-s19jproa", expected_output,
        )
        return {"status": "local_nopic_config_exported"}

    monkeypatch.setattr(recovery, "_extract", extract)
    monkeypatch.setattr(recovery, "_inspect_config", inspect)
    with pytest.raises(ValueError, match="differs from its pin"):
        recovery.recover_nvdata_config(source, runtime, **dict(expected, expected_image_sha256="0" * 64))
    assert observed == []
    result = recovery.recover_nvdata_config(source, runtime, **expected)
    assert not observed[0].exists()
    assert source.read_bytes() == data
    assert result["nvdata_image"] == {"bytes": len(data), "sha256": expected["expected_image_sha256"]}
    assert result["recovery_volume"] == "nvdada_log"


def test_recover_ubi_normal_package_parser_reports_without_configuration_values(tmp_path, monkeypatch, capsys):
    parser = argparse.ArgumentParser()
    package.register(parser.add_subparsers(required=True))
    image = tmp_path / "nvdata.bin"
    runtime = tmp_path / "signed-runtime"
    kernel = tmp_path / "guest-kernel"
    args = parser.parse_args([
        "package", "nopic-config", "recover-ubi", str(image), "--runtime", str(runtime),
        "--target", "am3-s19jproplus", "--expected-image-sha256", "c" * 64,
        "--guest-kernel", str(kernel), "--kernel-release", "7.0.0-fixture", "--json",
    ])

    def recover(path, package_path, **selected):
        assert (path, package_path) == (image, runtime)
        assert selected == {
            "expected_target": "am3-s19jproplus", "expected_image_sha256": "c" * 64,
            "guest_kernel": kernel, "kernel_release": "7.0.0-fixture", "output": None,
        }
        return {"status": "local_nopic_config_verified"}

    monkeypatch.setattr(recovery, "recover_nvdata_config", recover)
    assert args.func(args) == 0
    assert json.loads(capsys.readouterr().out) == {"status": "local_nopic_config_verified"}
