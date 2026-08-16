"""CLI coverage for read-only AM2 vendor-capsule inspection."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import tarfile

from dcent_toolbox.cli.commands import package


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    package.register(subparsers)
    return parser


def _rootfs_only(path: Path) -> None:
    with tarfile.open(path, "w:gz") as archive:
        data = b"\xd0\x0d\xfe\xedpayload"
        member = tarfile.TarInfo("uramdisk.image.gz")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))


def test_unsigned_rootfs_capsule_is_visible_but_never_install_authorized(
    tmp_path: Path, capsys
) -> None:
    capsule = tmp_path / "nand-install.tar.gz"
    _rootfs_only(capsule)
    args = _parser().parse_args(
        ["package", "am2-capsule", str(capsule), "--json"]
    )

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["envelope"] == "unsigned-rootfs-image-only"
    assert payload["vendor_capsule_contract_proven"] is False
    assert payload["dcent_persistent_install_authorized"] is False
    assert payload["device_contact"] == "none"


def test_missing_capsule_is_a_typed_no_contact_refusal(tmp_path: Path, capsys) -> None:
    args = _parser().parse_args(
        ["package", "am2-capsule", str(tmp_path / "missing.tar"), "--json"]
    )
    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["execution_state"] == "not_started"
    assert payload["device_contact"] == "none"
    assert payload["dcent_persistent_install_authorized"] is False
