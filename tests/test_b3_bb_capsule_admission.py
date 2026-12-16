"""Pass the real BB producer's exact output to a separately configured reader."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from tests.b3_bb_file_fixture import (ROOT, LAYOUTS, PUBLICATION, components, loader, producer_args,
                                     public_fixture, publish_bytes, publish_receipt, sha)

SCRIPT = Path("projects/dcentos/scripts/build_am3_bb_nand_capsule.py")
# Only fixture public trust enters the verifier process. The optional final
# argument replaces the decoded loader allowlist in this single process.
READER = """
import json,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from dcent_toolbox.core import am3_bb_nand_transaction as tx
path=Path(sys.argv[2])
report=tx.inspect_am3_bb_nand_capsule(path)
if len(sys.argv)==4:
    assert sys.argv[3] not in tx.KNOWN_BOOTLOADER_IMAGES
    tx.KNOWN_BOOTLOADER_IMAGES=frozenset([sys.argv[3]])
try:
    result=tx.load_boot_capsule(path)
except ValueError as exc:
    print(json.dumps([report.verdict,report.capsule_sha256,str(exc)]))
else:
    print(json.dumps([report.verdict,report.capsule_sha256,result['plan']['source_layout']]))
"""


def process(argv, cwd, **extra):
    return subprocess.run([sys.executable, *map(str, argv)], cwd=cwd, check=False, capture_output=True,
                          text=True, env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1", **extra})


def read_product(root, capsule, trusted, pin=None):
    args = ["-I", "-c", READER, root / "projects/dcent-toolbox/src", capsule]
    if pin:
        args.append(pin)
    result = process(args, root, DCENT_RELEASE_PUBKEY_FILE=str(trusted))
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def emit(root, args, expected=0):
    result = process([root / SCRIPT, *args], root)
    assert result.returncode == expected, (result.stderr, result.stdout)
    return json.loads(result.stdout) if expected == 0 else result.stderr


def new_signer(directory):
    signer = Ed25519PrivateKey.generate()
    raw = signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    (directory / "authority.raw").write_bytes(raw)
    (directory / "authority.hex").write_text(raw.hex())
    return signer, raw


def test_dialect_capsules_reproduce_and_require_external_trust(tmp_path):
    expected = public_fixture()
    public = bytes.fromhex(expected["public_ed25519_hex"])
    (tmp_path / "authority.raw").write_bytes(public)
    (tmp_path / "authority.hex").write_text(public.hex())
    wrong = tmp_path / "other.hex"
    wrong.write_text(bytes(range(32)).hex())
    run_pins = {}
    for layout in LAYOUTS:
        plan, members, _, runtime = components(layout)
        directory = tmp_path / layout
        args = producer_args(directory, layout, members)
        plan_path = directory / "plan.json"
        plan_path.write_text(json.dumps(plan))
        args.extend(["--fixture-boot-plan", str(plan_path)])
        manifest = emit(ROOT, args + ["--plan"])["manifest"]
        sig = directory / "signature"
        pinned = expected["products"][layout]
        assert sha(json.dumps(manifest, sort_keys=True, indent=2).encode()) == pinned["manifest_sha256"]
        sig.write_bytes(bytes.fromhex(pinned["signature_hex"]))
        args.extend(["--fixture-signature", str(sig), "--fixture-authority", str(tmp_path / "authority.raw")])
        first, second = directory / "first.tar.gz", directory / "second.tar.gz"
        first_result = emit(ROOT, args + ["--output", str(first)])
        assert first_result["scope"] == "ordinary-file recovery fixture"
        emit(ROOT, args + ["--output", str(second)])
        digest = sha(first.read_bytes())
        assert digest == pinned["capsule_sha256"]
        assert first.read_bytes() == second.read_bytes() and first_result["sha256"] == digest
        pin = sha(loader(layout))
        assert read_product(ROOT, first, tmp_path / "authority.hex", pin) == ["capsule_ready", digest, layout]
        assert read_product(ROOT, first, tmp_path / "authority.hex") == [
            "capsule_ready", digest, "bootloader command profile has not been decoded"]
        assert read_product(ROOT, first, wrong, pin)[0] != "capsule_ready"
        assert "already exists" in emit(ROOT, args + ["--output", str(first)], expected=2)
        sibling = next(item for item in LAYOUTS if item != layout)
        assert "single dialect" in emit(ROOT, args + ["--source-layout", sibling, "--plan"], expected=2)
        assert "release signing inputs" in emit(ROOT, args + ["--key", "forbidden", "--plan"], expected=2)
        sig.write_bytes(bytes(64))
        assert "invalid detached" in emit(ROOT, args + ["--output", str(directory / "bad")], expected=2)
        assert not (directory / "bad").exists()
        plan_path.write_text(json.dumps({**plan, "bootloader_image_sha256": sha(loader(sibling))}))
        assert "synthetic loader" in emit(ROOT, args + ["--plan"], expected=2)
        # Change actual member bytes while leaving the signed manifest intact.
        with tarfile.open(first) as archive:
            contents = {name: archive.extractfile(name).read() for name in archive.getnames()}
        contents["payload/uImage"] += b"changed"
        from io import BytesIO
        bad = directory / "tampered.tar.gz"
        with tarfile.open(bad, "w:gz") as archive:
            for name, data in contents.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, BytesIO(data))
        assert read_product(ROOT, bad, tmp_path / "authority.hex", pin)[0] != "capsule_ready"
        run_pins[layout] = publish_receipt(PUBLICATION, first, public, manifest, runtime)
    publish_bytes(PUBLICATION / "verified-pair.json", (json.dumps(run_pins, indent=2) + "\n").encode())


def test_fixture_planner_rejects_incomplete_and_untyped_plan(tmp_path):
    layout = LAYOUTS[0]
    plan, members, _, _ = components(layout)
    args = producer_args(tmp_path / "inputs", layout, members)
    path = tmp_path / "plan.json"
    extra = tmp_path / "extra"
    extra.write_bytes(b"inert")
    options = [*args, "--fixture-boot-plan", str(path), "--plan"]
    path.write_text(json.dumps(plan))
    assert "fixed stage1" in emit(ROOT, [*options, "--member", f"extra={extra}"], expected=2)
    for overrides, error in [
        ({"unexpected": 1}, "exact ordinary-file boot plan"),
        ({"source_bootcmd_sha256": None}, "original-source digest"),
        ({"compatible": []}, "exact model"),
        ({"sd_recovery_files": {}}, "recovery digests"),
    ]:
        path.write_text(json.dumps({**plan, **overrides}))
        assert error in emit(ROOT, options, expected=2)


@pytest.mark.parametrize("revision", ["5e4b400a0ee1535866765daf39a4f971031b92b6",
                                      "3468be36df2cb201d28f3e8819447002811a3284"])
def test_authenticated_generic_producer_reaches_missing_plan_boundary(tmp_path, revision, record_property):
    # Exercise pristine, revision-pinned reader and producer. The injected signer
    # only touches a public manifest and signature in disposable fixture storage.
    import io
    tracked = [str(SCRIPT), "projects/dcentos/scripts/sign_release_artifact.py",
               "projects/dcentos/scripts/runtime_image_manifest.py", "projects/dcent-toolbox/src"]
    snapshot = subprocess.run(["git", "archive", revision, "--", *tracked], cwd=ROOT,
                              capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(snapshot)) as archive:
        archive.extractall(tmp_path, filter="data")
    layout = LAYOUTS[0]
    _, members, _, _ = components(layout)
    args = producer_args(tmp_path / "inputs", layout, members)
    path = tmp_path / "generic.tar.gz"
    public = tmp_path / "public.hex"
    args += ["--key", str(tmp_path / "placeholder"), "--pubkey", str(public), "--output", str(path)]
    fixture = public_fixture()["generic_comparison"]
    public.write_text(fixture["public_ed25519_hex"])
    harness = """
import hashlib,sys,subprocess,runpy
from pathlib import Path
from unittest.mock import patch
script, expected, signature, *argv=sys.argv[1:]
sys.path.insert(0,str(Path(script).parent))
def sign(command,**kwargs):
    assert Path(command[1]).name=='sign_release_artifact.py'
    assert hashlib.sha256(Path(command[2]).read_bytes()).hexdigest() == expected
    Path(command[command.index('--output-sig')+1]).write_bytes(bytes.fromhex(signature))
    return subprocess.CompletedProcess(command,0,'','')
with patch('subprocess.run',sign):
    sys.exit(runpy.run_path(script)['main'](argv))
"""
    (tmp_path / "placeholder").write_text("inert signer argument")
    result = process(["-I", "-c", harness, tmp_path / SCRIPT, fixture["manifest_sha256"], fixture["signature_hex"], *args], tmp_path)
    assert result.returncode == 0, result.stderr
    assert read_product(tmp_path, path, public) == [
        "capsule_ready", sha(path.read_bytes()), "exact signed BB boot plan required"]

    record_property("revision", revision)
    record_property("capsule_sha256", sha(path.read_bytes()))
    record_property("manifest_sha256", fixture["manifest_sha256"])
    record_property("inspection", "capsule_ready")
    record_property("refusal", "exact signed BB boot plan required")
