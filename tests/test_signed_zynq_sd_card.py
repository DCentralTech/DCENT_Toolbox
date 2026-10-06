"""Producer-manifest parity and signed native30 installer dispatch, offline.

The card decoder is injected in dispatch tests; these tests do not claim a
complete filesystem build or hardware boot. Signature verification is real.
"""
import ast
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import signed_zynq_sd_card as signed
from dcent_toolbox.core import sd_first_install as install


def producer_manifest(target, path, raw):
    """Evaluate the producer's actual manifest expression with bounded fixtures."""
    source = Path(__file__).resolve().parents[2] / "dcentos/scripts/native_zynq_sd/prepare_card.py"
    tree = ast.parse(source.read_bytes())
    assignments = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                   and any(isinstance(name, ast.Name) and name.id == "manifest" for name in node.targets)]
    assert len(assignments) == 1
    expression = ast.Expression(assignments[0].value)
    pin = lambda data: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    layout = signed.native.geometry(target)
    native = {"schema": "dcentos.native_zynq_sd_successor_native.v1", "native_checkpoint": 30,
              "executables": {name: dict(zip(("bytes", "sha256"), pair))
                              for name, pair in signed.native.NATIVE30.items()},
              "release_authentication_verified": False}
    return eval(compile(expression, str(source), "eval"), {"__builtins__": {}}, {
        "target": target, "image": path, "checked": {"image": pin(raw), "partitions": [], "boot_files": {}},
        "selected": layout, "root": b"root", "data": b"data", "fat_raw": b"fat",
        "root_plan": {"native": native}, "pin": pin, "json": json})


@pytest.mark.parametrize("target", sorted(signed.native.ROOTS))
def test_actual_producer_manifest_matches_independent_native30_contract(target):
    path = Path("dcentos-sd.img")
    document = producer_manifest(target, path, b"fixture")
    layout = signed.native.geometry(target)
    document["image_size_bytes"] = layout["image_bytes"]
    signed.native._manifest(document, target, layout)
    assert document["schema"] == signed.native.SCHEMA
    assert "target" not in document  # Producer identity is board_target.


@pytest.fixture(params=["am1-s9i", "am2-s17p"])
def card(tmp_path, monkeypatch, request):
    target = request.param
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    path = tmp_path / "dcentos-sd.img"
    raw = b"bounded signed card dispatch fixture"
    path.write_bytes(raw)
    document = producer_manifest(target, path, raw)
    document["image_size_bytes"] = signed.native.geometry(target)["image_bytes"]
    sidecar = Path(str(path) + ".manifest.json")
    sidecar.write_bytes(json.dumps(document).encode())
    Path(str(path) + ".sig").write_bytes(key.sign(raw))
    calls = []
    def inspect(observed, manifest, target):
        assert observed == raw and manifest == document
        calls.append(target)
        return {"board_target": target, "image_sha256": hashlib.sha256(raw).hexdigest(),
                "image_bytes": len(raw), "qualified_full_candidate": True}
    monkeypatch.setattr(signed.native, "inspect_zynq_card", inspect)
    monkeypatch.setattr(install, "write_sdcard", lambda *a, **k: pytest.fail("device writer contacted"))
    return path, sidecar, document, calls


def test_ordinary_sd_install_accepts_signed_producer_schema(card):
    path, _, _, calls = card
    target = card[2]["board_target"]
    result = install.plan_sd_first_install(target, path, dry_run=True)
    assert result["sd_first_state"] == "dry_run_ready", result
    assert result["build_plan"]["release_authentication_verified"] is True
    assert calls == [target]


@pytest.mark.parametrize("fault", ["unsigned", "altered", "untrusted", "target", "incomplete", "nand"])
def test_invalid_native30_never_falls_back_or_reaches_writer(card, fault):
    path, sidecar, document, calls = card
    target = document["board_target"]
    if fault == "unsigned": Path(str(path) + ".sig").unlink()
    if fault == "altered": path.write_bytes(b"changed")
    if fault == "untrusted":
        Path(str(path) + ".sig").write_bytes(Ed25519PrivateKey.generate().sign(path.read_bytes()))
    if fault == "target": document["board_target"] = "am2-t17"
    if fault == "incomplete": document["allow_incomplete"] = True
    if fault == "nand": document["nand_mutation_authorized"] = True
    sidecar.write_bytes(json.dumps(document).encode())
    result = install.plan_sd_first_install(target, path, "never-open", dry_run=False, yes=True)
    assert result["sd_first_state"] == "payload_invalid", result
    assert result["write_outcome"] == "not_attempted"
    assert calls == []


def test_signed_card_still_requires_independent_content_validation(card, monkeypatch):
    path, _, document, _ = card
    def refuse(*args):
        raise ValueError("independent root inspection failed")
    monkeypatch.setattr(signed.native, "inspect_zynq_card", refuse)
    result = install.plan_sd_first_install(document["board_target"], path, "never-open", dry_run=False)
    assert result["sd_first_state"] == "payload_invalid"
    assert "independent root inspection failed" in result["message"]
