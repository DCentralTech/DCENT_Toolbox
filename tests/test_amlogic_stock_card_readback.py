# SPDX-License-Identifier: GPL-3.0-only
import argparse
import hashlib
import json

import pytest

from dcent_toolbox.cli.commands import recovery
from dcent_toolbox.core import amlogic_sd_burn_card as card
from dcent_toolbox.core.amlogic_stock_card_readback import verify_stock_card


@pytest.fixture
def stock_card(tmp_path, monkeypatch):
    archive = tmp_path / "registered-stock.zip"
    stock_roles = {name: (name + " independent source").encode() for name in card.BURN_SLOT_MEMBERS}
    analysis = {
        "profile": "test-stock-profile",
        "source_sha256": "a" * 64,
        "burn_effects": {"erase_bootloader": True, "erase_flash": True, "automatic_reboot": True},
    }

    def admit(path, *, target):
        assert path == archive and target == "am3-s21pro"
        return analysis, stock_roles

    monkeypatch.setattr(card, "_admit_stock_burn_inputs", admit)
    descriptions = {
        name: {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "slot": "vendor-burn-window"}
        for name, body in stock_roles.items()
    }
    manifest = {
        "schema": card.AML_BURN_CARD_SCHEMA,
        "target": "am3-s21pro",
        "stock_profile": analysis["profile"],
        "stock_source_sha256": analysis["source_sha256"],
        "burn_effects": analysis["burn_effects"],
        "members": descriptions,
    }
    members = {
        **stock_roles,
        card.CARD_MEMBER_MANIFEST: json.dumps(manifest).encode(),
        card.CARD_MEMBER_README: b"Stock recovery documentation",
    }
    path = tmp_path / "transferred.img"
    return path, archive, members


def _write_card(path, members):
    raw = card.build_card_image_bytes(members)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def test_stock_card_cli_readback_accepts_a_renamed_image_without_a_sidecar(stock_card, capsys):
    image, archive, members = stock_card
    sha = _write_card(image, members)
    parser = argparse.ArgumentParser()
    recovery.register(parser.add_subparsers(required=True))
    args = parser.parse_args([
        "recovery", "amlogic-stock-card-readback", str(image), "--board-target", "am3-s21pro",
        "--stock-archive", str(archive), "--expected-image-sha256", sha.upper(),
    ])
    args.output_format = "json"
    assert args.func(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["image_sha256"] == sha
    assert report["members"] == sorted(members)
    assert report["full_image_sha256_verified"] is True
    assert report["external_media_write_authorized"] is False
    assert report["vendor_recovery_only"] is True
    assert "vendor SD/USB recovery" in report["recovery_guidance"]
    assert report["device_contact"] == "none"
    assert list(image.parent.iterdir()) == [image]


@pytest.mark.parametrize("defect", ["digest", "vendor", "manifest", "extra"])
def test_stock_card_requires_image_custody_and_an_independently_admitted_source(stock_card, defect):
    image, archive, members = stock_card
    match = "Complete stock card image SHA-256 differs"
    if defect == "vendor":
        members[card.CARD_MEMBER_LOADER] = b"Different source bytes"
        match = "FAT member differs from the admitted stock archive"
    if defect == "manifest":
        manifest = json.loads(members[card.CARD_MEMBER_MANIFEST])
        manifest["stock_source_sha256"] = "b" * 64
        members[card.CARD_MEMBER_MANIFEST] = json.dumps(manifest).encode()
        match = "Embedded stock card manifest differs for stock_source_sha256"
    if defect == "extra":
        members["note.txt"] = b"Unrelated text"
        match = "Stock-only FAT member roster differs"
    sha = _write_card(image, members)
    expected = "0" * 64 if defect == "digest" else sha
    with pytest.raises(ValueError, match=match):
        verify_stock_card(image, board_target="am3-s21pro", stock_archive=archive, expected_image_sha256=expected)
