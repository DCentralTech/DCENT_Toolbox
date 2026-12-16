#!/usr/bin/env python3
"""Smoke an installed binary using only the host Python standard library."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from zipfile import ZIP_DEFLATED, ZipFile


def _command_output(executable, env, args, expected_code=0):
    result = subprocess.run([str(executable), *args], cwd=executable.parent,
        env=env, capture_output=True, text=True, timeout=60)
    if result.returncode != expected_code:
        detail = result.stderr[-2000:] or result.stdout[-2000:]
        raise ValueError(f"packaged smoke failed: {' '.join(args)}: "
            f"exit {result.returncode}, expected {expected_code}: {detail}")
    return result.stdout


def _smoke_stock_route(executable, env):
    cases = (
        ("amlogic", "AMLCtrl A113D", "A113D", ["BHB42601"] * 3, "am3-s19jpro-pic",
         "dcent sdcard install --board-target am3-s19jpro-aml"),
        ("amlogic", "AMLCtrl A113D", "A113D", ["BHB42603"] * 3, "am3-s19jpro-nopic",
         "dcent sdcard s19jpro-bhb42603-aml-model verify"),
        ("amlogic", "AMLCtrl A113D", "A113D", ["BHB42631"] * 3, "am3-s19jpro-nopic",
         "dcent sdcard s19jpro-bhb42631-aml-model verify"),
        ("am3-bb", "BBCtrl C78", "AM335x", ["BHB42621"] * 3, "am3-bb-s19jpro-pic",
         "dcent sdcard boot-inputs inspect --board-target am3-bb-s19jpro-pic"),
        ("am3-bb", "BBCtrl C78", "AM335x", ["BHB42631"] * 3, "am3-bb-s19jpro-nopic",
         "dcent sdcard boot-inputs inspect --board-target am3-bb-s19jpro-nopic"),
        ("amlogic", "AMLCtrl A113D", "A113D", ["BHB42601", "BHB42601", "BHB42631"], None, None),
    )
    stock_bmu = "Antminer-S19j-Pro-merge-release-20221226125147.bmu"
    with tempfile.TemporaryDirectory(prefix="toolbox stock smoke ") as directory:
        evidence = Path(directory) / "controller evidence.json"
        for family, controller, soc, hashboards, expected_target, expected_command in cases:
            evidence.write_text(json.dumps({
                "schema_version": 1,
                "miner_model_observations": ["Antminer S19j Pro"],
                "board_family_observations": [family],
                "controller_observations": [controller],
                "soc_observations": [soc],
                "hashboard_observations": hashboards,
                "source_firmware_observations": ["Bitmain stock"],
            }), encoding="utf-8")
            args = ("--json", "controlboard-route", "--evidence", str(evidence))
            selected = expected_target is not None
            report = json.loads(_command_output(executable, env, args, 0 if selected else 2))
            stock_input = report.get("stock_boot_input", {})
            if (report.get("selected") is not selected
                    or stock_input.get("board_target") != expected_target
                    or report.get("device_contact") != "none"
                    or report.get("selector_authorizes_execution") is not False
                    or report.get("selector_persistent_install_authorized") is not False):
                raise ValueError(f"packaged stock route returned unexpected evidence for {controller} {hashboards}")
            if expected_command is not None and (
                    stock_input.get("source_artifacts") != [stock_bmu]
                    or report.get("identity", {}).get("hashboard") != hashboards[0]
                    or not (report.get("recommended_command", "") + " ").startswith(expected_command + " ")):
                raise ValueError(f"packaged stock route returned the wrong handoff for {controller} {hashboards}")


def _smoke_classic_wizard(executable, env):
    fixture_path = Path(__file__).with_name("fixtures") / "classic-sd-smoke.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    manifest = fixture["manifest"]
    expected_image = manifest["image"]
    with tempfile.TemporaryDirectory(prefix="toolbox Classic wizard ") as directory:
        workspace = Path(directory).resolve(strict=True)
        raw = workspace / expected_image["name"]
        archive = workspace / "native-sd.img.zip"
        with raw.open("xb") as handle:
            handle.truncate(expected_image["bytes"])
            for patch in fixture["image_patches"]:
                handle.seek(patch["offset"])
                handle.write(bytes.fromhex(patch["hex"]))
        metadata = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("ascii")
        with ZipFile(archive, "x", ZIP_DEFLATED) as bundle:
            bundle.writestr(raw.name + ".manifest.json", metadata)
            bundle.writestr(raw.name + ".sig", bytes.fromhex(fixture["signature_hex"]))
            bundle.write(raw, raw.name)
        args = ("--json", "tui", "--check-classic-release", str(archive))
        trust_env = {key: value for key, value in env.items()
                     if key not in {"DCENT_RELEASE_PUBKEY_FILE", "DCENT_RELEASE_PUBKEY_HEX"}}
        refused = json.loads(_command_output(executable, trust_env, args, expected_code=2))
        if (refused.get("state") != "classic_wizard_check_refused"
                or refused.get("release_authentication_verified") is not False
                or refused.get("device_contact") != "none"
                or "signature" not in refused.get("reason", "").lower()):
            raise ValueError("packaged Classic wizard did not refuse the fixture under default publisher trust")

        trust_env["DCENT_RELEASE_PUBKEY_HEX"] = fixture["public_key_hex"]
        report = json.loads(_command_output(executable, trust_env, args))
        if (report.get("state") != "signed_classic_native_card_reviewed"
                or report.get("board_target") != manifest["board_target"]
                or report.get("version") != manifest["version"]
                or report.get("image_sha256") != expected_image["sha256"]
                or report.get("image_bytes") != expected_image["bytes"]
                or report.get("source_archive", {}).get("sha256") != hashlib.sha256(archive.read_bytes()).hexdigest()
                or report.get("release_authentication_verified") is not True
                or report.get("physical_boot_witnessed") is not False
                or report.get("device_contact") != "none"):
            raise ValueError("packaged Classic wizard returned unexpected release verification evidence")
        return report


def smoke(executable: Path, expected_version: str):
    env = os.environ.copy()
    for name in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(name, None)
    env.update({"NO_COLOR": "1", "DCENT_NO_BANNER": "1", "DCENT_NO_EXIT_CARD": "1"})
    outputs = {}
    for args in (("--version",), ("--help",), ("doctor", "--help"), ("self-update", "--help")):
        outputs[" ".join(args)] = _command_output(executable, env, args)
    if outputs["--version"].strip() != f"dcent-toolbox {expected_version}":
        raise ValueError("packaged executable version differs from project metadata")
    if "https://d-central.tech/fund/" not in outputs["--help"]:
        raise ValueError("packaged help lost the Fund link")
    if "usage:" not in outputs["doctor --help"].lower() or "--check" not in outputs["self-update --help"]:
        raise ValueError("packaged command registry is incomplete")
    _smoke_stock_route(executable, env)
    _smoke_classic_wizard(executable, env)


def verify_artifacts(directory):
    result = json.loads((directory / "build-result.json").read_text())
    artifacts = result.get("artifacts") if isinstance(result, dict) else None
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("artifact checksum roster must be nonempty")
    names = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict) or set(artifact) != {"name", "size", "sha256"}:
            raise ValueError("invalid artifact checksum record")
        name = artifact["name"]
        if (not isinstance(name, str) or not name or Path(name).name != name
                or "/" in name or "\\" in name or name in names
                or Path(name).suffix not in (".exe", ".pkg", ".zip")):
            raise ValueError("invalid artifact basename")
        names.add(name)
        if (type(artifact["size"]) is not int or artifact["size"] <= 0
                or not isinstance(artifact["sha256"], str) or len(artifact["sha256"]) != 64
                or any(character not in "0123456789abcdef" for character in artifact["sha256"])):
            raise ValueError("invalid artifact size/digest")
        path = directory / name
        sidecar = directory / (name + ".sha256")
        if path.is_symlink() or sidecar.is_symlink() or not path.is_file() or not sidecar.is_file():
            raise ValueError("artifact and sidecar must be regular files")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        expected = f"{digest.hexdigest()}  {name}\n"
        if (path.stat().st_size != artifact["size"] or digest.hexdigest() != artifact["sha256"]
                or sidecar.read_text() != expected):
            raise ValueError("downloaded artifact/sidecar checksum mismatch")
    transported = {path.name for path in directory.iterdir() if path.suffix in (".exe", ".pkg", ".zip")}
    if transported != names:
        raise ValueError("transported installers/archives differ from the checksum roster")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path, required=True)
    parser.add_argument("--executable", type=Path)
    args = parser.parse_args()
    metadata = verify_artifacts(args.artifact_dir)
    if args.executable:
        smoke(args.executable.resolve(), metadata["version"])
    print("Toolbox artifact checks passed")
