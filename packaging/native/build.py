#!/usr/bin/env python3
"""Build, smoke-test and wrap the native one-folder Toolbox. No publication."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import zipfile

PROJECT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT / "src"))
from dcent_toolbox.core import channel_feed as wire
from dcent_toolbox.core import self_update


def run(command, *, env=None, timeout=900):
    # Certificate passwords are never accepted as driver arguments or printed.
    result = subprocess.run([str(part) for part in command], env=env, cwd=PROJECT,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        # Tool output may contain certificate context. Retain only ordinary
        # build diagnostics; signing/notary commands fail with a bounded label.
        tool = Path(str(command[0])).stem.lower()
        if tool not in ("signtool", "security", "xcrun", "productsign", "codesign"):
            print(result.stdout[-12000:] + result.stderr[-12000:], file=sys.stderr)
        raise ValueError(f"{tool} exited {result.returncode}")
    return result.stdout


def signing_mode(target, env):
    windows = ("DCENT_WINDOWS_CERT_THUMBPRINT", "DCENT_SIGNTOOL")
    mac = ("DCENT_MAC_APP_IDENTITY", "DCENT_MAC_INSTALLER_IDENTITY", "DCENT_MAC_NOTARY_PROFILE")
    required, foreign = (windows, mac) if target.startswith("windows-") else (mac, windows)
    if any(env.get(name) for name in foreign):
        raise ValueError("signing credentials belong to a different build platform")
    present = [bool(env.get(name)) for name in required]
    if any(present) and not all(present):
        raise ValueError("incomplete publisher signing configuration")
    return "SIGNED" if all(present) else "UNSIGNED"


from smoke import smoke


def stamp(path: Path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return {"name": path.name, "sha256": digest.hexdigest(), "size": path.stat().st_size}


def windows_sign(path, env):
    run([env["DCENT_SIGNTOOL"], "sign", "/sha1", env["DCENT_WINDOWS_CERT_THUMBPRINT"],
         "/fd", "SHA256", "/tr", "http://timestamp.digicert.com", "/td", "SHA256", path])
    run([env["DCENT_SIGNTOOL"], "verify", "/pa", "/all", path])


def windows_package(payload, output, stem, version, iscc, env, signed):
    if signed:
        for path in sorted(payload.rglob("*")):
            if path.is_file() and path.suffix.lower() in (".exe", ".dll", ".pyd"):
                windows_sign(path, env)
    run([iscc, f"/DPayloadDir={payload}", f"/DOutputDir={output}",
         f"/DBuildVersion={version}", f"/DArtifactStem={stem}", Path(__file__).with_name("toolbox.iss")])
    installer = output / f"{stem}.exe"
    if signed:
        windows_sign(installer, env)
    return installer


def mac_package(payload, output, stem, version, env, signed, target):
    root = output / "pkg-root"
    app = root / "Library/D-Central/Toolbox"
    app.parent.mkdir(parents=True)
    shutil.copytree(payload, app, symlinks=True)
    binary = root / "usr/local/bin/dcent"
    binary.parent.mkdir(parents=True)
    binary.symlink_to("/Library/D-Central/Toolbox/dcent")
    scripts = output / "pkg-scripts"
    scripts.mkdir()
    # Refuse replacing another product's CLI and wrong CPU hosts. No fetching,
    # shell profile edits or launching the installed tool in package scripts.
    arch = "arm64" if target == "macos-arm64" else "x86_64"
    preinstall = scripts / "preinstall"
    preinstall.write_bytes((f'#!/bin/sh\nset -eu\n[ "$(/usr/bin/uname -m)" = "{arch}" ] || exit 1\n'
        'existing="${3}/usr/local/bin/dcent"\n'
        'if [ -e "$existing" ] || [ -L "$existing" ]; then\n'
        '  [ -L "$existing" ] && [ "$(/usr/bin/readlink "$existing")" = "/Library/D-Central/Toolbox/dcent" ] || exit 1\n'
        'fi\n').encode())
    preinstall.chmod(0o755)
    unsigned = output / (f"{stem}.pkg" if not signed else "unsigned-intermediate.pkg")
    run(["pkgbuild", "--root", root, "--scripts", scripts, "--identifier", "tech.d-central.toolbox",
         "--version", version, "--install-location", "/", "--ownership", "recommended", unsigned])
    installer = unsigned
    if signed:
        installer = output / f"{stem}.pkg"
        run(["productsign", "--sign", env["DCENT_MAC_INSTALLER_IDENTITY"], unsigned, installer])
        run(["pkgutil", "--check-signature", installer])
        run(["xcrun", "notarytool", "submit", installer, "--keychain-profile", env["DCENT_MAC_NOTARY_PROFILE"], "--wait"], timeout=1200)
        run(["xcrun", "stapler", "staple", installer])
        run(["spctl", "--assess", "--type", "install", installer])
        unsigned.unlink()
    return installer


def build(args):
    target = self_update.platform_target()
    env = os.environ.copy()
    mode = signing_mode(target, env)
    # A fresh caller-owned output avoids deleting a mount or reusing old bytes.
    output = args.output.resolve()
    if output.exists():
        raise ValueError("output must be a fresh, nonexistent directory")
    if any((args.feed_url, args.public_key, args.channel)) and not all((args.feed_url, args.public_key, args.channel)):
        raise ValueError("packaged update policy requires URL, public key and channel together")
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    version = tomllib.loads((PROJECT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    wire.version(version)
    if target.startswith("windows-"):
        iscc = args.iscc or shutil.which("ISCC.exe")
        if not iscc or not Path(iscc).is_file():
            raise ValueError("Inno Setup 6 compiler required: pass --iscc")
    output.mkdir(parents=True)
    # Ambient policy is never copied into a build; only explicit CLI fields.
    env.pop("DCENT_TOOLBOX_BUILD_POLICY", None)
    if args.public_key:
        policy = {"schema": 1, "product": "DCENT_TOOLBOX", "platform_target": target,
                  "release_channel": args.channel, "public_key": wire.public_key(args.public_key).hex(),
                  "feed_url": args.feed_url}
        self_update.validate_policy(policy, target)
        path = output / self_update.POLICY_NAME
        path.write_bytes((json.dumps(policy, sort_keys=True) + "\n").encode())
        env["DCENT_TOOLBOX_BUILD_POLICY"] = str(path)
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--distpath", output / "dist",
         "--workpath", output / "work", Path(__file__).with_name("dcent.spec")], env=env, timeout=1800)
    payload = output / "dist/dcent"
    executable = payload / ("dcent.exe" if target.startswith("windows-") else "dcent")
    smoke(executable, version)
    stem = f"dcent-toolbox-{version}-{target}-{mode}"
    if target.startswith("windows-"):
        installer = windows_package(payload, output, stem, version, iscc, env, mode == "SIGNED")
    else:
        installer = mac_package(payload, output, stem, version, env, mode == "SIGNED", target)
    smoke(executable, version)
    archive = output / f"{stem}-onedir.zip"
    # zipfile loses Unix links/modes; ditto retains PyInstaller framework links.
    if target.startswith("macos-"):
        run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", payload, archive])
    else:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in sorted(payload.rglob("*")):
                if path.is_file():
                    bundle.write(path, path.relative_to(payload.parent).as_posix())
    artifacts = [stamp(installer), stamp(archive)]
    for artifact in artifacts:
        (output / (artifact["name"] + ".sha256")).write_bytes(f"{artifact['sha256']}  {artifact['name']}\n".encode())
    result = {"schema": 1, "product": "DCENT_TOOLBOX", "version": version, "platform_target": target,
              "publisher_signature": mode, "update_policy": bool(args.public_key), "artifacts": artifacts}
    (output / "build-result.json").write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--iscc", help="Exact Inno Setup 6 compiler path (Windows)")
    parser.add_argument("--feed-url")
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--channel", choices=("beta", "stable"))
    args = parser.parse_args()
    try:
        build(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"native Toolbox build failed: {error}\n")


if __name__ == "__main__":
    main()
