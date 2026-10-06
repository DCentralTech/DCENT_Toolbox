#!/usr/bin/env python3
"""Smoke an installed binary using only the host Python standard library."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def smoke(executable: Path, expected_version: str):
    env = os.environ.copy()
    for name in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(name, None)
    env.update({"NO_COLOR": "1", "DCENT_NO_BANNER": "1", "DCENT_NO_EXIT_CARD": "1"})
    outputs = {}
    for args in (("--version",), ("--help",), ("doctor", "--help"), ("self-update", "--help")):
        result = subprocess.run([str(executable), *args], cwd=executable.parent,
            env=env, capture_output=True, text=True, timeout=60)
        if result.returncode:
            raise ValueError(f"packaged smoke failed: {' '.join(args)}: {result.stderr[-2000:]}")
        outputs[" ".join(args)] = result.stdout
    if outputs["--version"].strip() != f"dcent-toolbox {expected_version}":
        raise ValueError("packaged executable version differs from project metadata")
    if "https://d-central.tech/fund/" not in outputs["--help"]:
        raise ValueError("packaged help lost the Fund link")
    if "usage:" not in outputs["doctor --help"].lower() or "--check" not in outputs["self-update --help"]:
        raise ValueError("packaged command registry is incomplete")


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
