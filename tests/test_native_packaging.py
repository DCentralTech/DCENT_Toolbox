"""Native build trust switches and real output checks; no publisher credentials."""
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "packaging/native"
sys.path.insert(0, str(NATIVE))
spec = importlib.util.spec_from_file_location("toolbox_native_build", NATIVE / "build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
from smoke import verify_artifacts


def test_signing_is_absent_by_default_and_partial_or_cross_platform_never_silently_unsigned():
    assert build.signing_mode("windows-x86_64", {}) == "UNSIGNED"
    assert build.signing_mode("macos-arm64", {}) == "UNSIGNED"
    windows = {"DCENT_WINDOWS_CERT_THUMBPRINT": "fixture", "DCENT_SIGNTOOL": "fixture"}
    mac = {name: "fixture" for name in ("DCENT_MAC_APP_IDENTITY", "DCENT_MAC_INSTALLER_IDENTITY", "DCENT_MAC_NOTARY_PROFILE")}
    assert build.signing_mode("windows-x86_64", windows) == "SIGNED"
    assert build.signing_mode("macos-x86_64", mac) == "SIGNED"
    for target, values in (("windows-x86_64", mac), ("macos-arm64", windows),
                           ("windows-x86_64", {"DCENT_SIGNTOOL": "fixture"}),
                           ("macos-arm64", {"DCENT_MAC_APP_IDENTITY": "fixture"})):
        with pytest.raises(ValueError): build.signing_mode(target, values)


def test_artifact_checksum_checks_final_bytes_and_rejects_path_escape(tmp_path):
    artifact = tmp_path / "dcent-toolbox-2.5.0-windows-x86_64-UNSIGNED.exe"
    artifact.write_bytes(b"a bounded fixture")
    metadata = build.stamp(artifact)
    (tmp_path / (artifact.name + ".sha256")).write_bytes(f"{metadata['sha256']}  {artifact.name}\n".encode())
    result = {"artifacts": [metadata]}
    (tmp_path / "build-result.json").write_text(json.dumps(result))
    assert verify_artifacts(tmp_path) == result
    artifact.write_bytes(b"tampered")
    with pytest.raises(ValueError): verify_artifacts(tmp_path)
    metadata["name"] = "../foreign.exe"
    (tmp_path / "build-result.json").write_text(json.dumps(result))
    with pytest.raises(ValueError): verify_artifacts(tmp_path)


def test_windows_wrapper_uses_payload_and_final_signature_checks(tmp_path, monkeypatch):
    calls = []
    payload = tmp_path / "dcent"; payload.mkdir()
    (payload / "dcent.exe").write_bytes(b"fixture")
    monkeypatch.setattr(build, "run", lambda args, **kwargs: calls.append([str(x) for x in args]))
    result = build.windows_package(payload, tmp_path, "fixture-UNSIGNED", "2.5.0", "ISCC.exe", {}, False)
    assert result.name == "fixture-UNSIGNED.exe"
    assert len(calls) == 1 and calls[0][0] == "ISCC.exe"
    assert f"/DPayloadDir={payload}" in calls[0]
    calls.clear()
    env = {"DCENT_SIGNTOOL": "signtool", "DCENT_WINDOWS_CERT_THUMBPRINT": "test-thumbprint"}
    build.windows_package(payload, tmp_path, "fixture-SIGNED", "2.5.0", "ISCC.exe", env, True)
    assert [c[1] for c in calls if c[0] == "signtool"] == ["sign", "verify", "sign", "verify"]


@pytest.mark.parametrize("defect", ["empty", "duplicate", "unlisted_installer", "boolean_size"])
def test_transported_checksum_roster_cannot_omit_or_repeat_an_installer(tmp_path, defect):
    artifact = tmp_path / "toolbox-UNSIGNED.exe"
    artifact.write_bytes(b"actual transport fixture")
    metadata = build.stamp(artifact)
    (tmp_path / (artifact.name + ".sha256")).write_bytes(f"{metadata['sha256']}  {artifact.name}\n".encode())
    records = [metadata]
    if defect == "empty":
        records = []
    elif defect == "duplicate":
        records.append(dict(metadata))
    elif defect == "unlisted_installer":
        (tmp_path / "unchecked.pkg").write_bytes(b"unlisted transport fixture")
    else:
        metadata["size"] = True
    (tmp_path / "build-result.json").write_bytes(json.dumps({"artifacts": records}).encode())
    with pytest.raises(ValueError):
        verify_artifacts(tmp_path)


@pytest.mark.parametrize("target,arch", [("macos-x86_64", "x86_64"), ("macos-arm64", "arm64")])
def test_mac_wrapper_copies_payload_and_requires_arch_and_nonforeign_cli(tmp_path, monkeypatch, target, arch):
    # This tests real staging and script generation; Apple tools run in CI.
    calls = []
    links = []
    if sys.platform == "win32":
        # Windows without Developer Mode cannot create POSIX symlinks. Record
        # only that OS syscall here; the same test creates/checks real links
        # on Linux/macOS, and CI installs the actual macOS package.
        monkeypatch.setattr(Path, "symlink_to", lambda path, target: links.append((path, target)))
    payload = tmp_path / "payload"; payload.mkdir()
    (payload / "dcent").write_bytes(b"bounded payload fixture")
    monkeypatch.setattr(build, "run", lambda args, **kwargs: calls.append([str(x) for x in args]))
    output = tmp_path / "out"; output.mkdir()
    result = build.mac_package(payload, output, "test-UNSIGNED", "2.5.0", {}, False, target)
    assert result == output / "test-UNSIGNED.pkg"
    assert (output / "pkg-root/Library/D-Central/Toolbox/dcent").read_bytes() == b"bounded payload fixture"
    link = output / "pkg-root/usr/local/bin/dcent"
    if sys.platform == "win32":
        assert links == [(link, "/Library/D-Central/Toolbox/dcent")]
    else:
        assert link.is_symlink() and str(link.readlink()) == "/Library/D-Central/Toolbox/dcent"
    script = (output / "pkg-scripts/preinstall").read_text()
    assert f'"$(/usr/bin/uname -m)" = "{arch}"' in script
    assert '[ -L "$existing" ]' in script and 'readlink "$existing"' in script and '|| exit 1' in script
    assert calls[0][0] == "pkgbuild" and "--scripts" in calls[0]


def test_native_spec_includes_package_data_metadata_and_uses_only_onedir():
    source = (NATIVE / "dcent.spec").read_text()
    assert 'copy_metadata("dcent-toolbox")' in source
    assert 'collect_data_files("dcent_toolbox")' in source
    assert 'exclude_binaries=True' in source and 'COLLECT(' in source
    assert 'onefile' not in source
    installer = (NATIVE / "toolbox.iss").read_text()
    assert "PrivilegesRequired=lowest" in installer
    assert "recursesubdirs" in installer


def test_native_spec_keeps_exact_path_loaded_python_helpers():
    # Execute the actual spec's asset selection with tiny PyInstaller graph
    # stand-ins. The collector walks real source files, including known helper
    # paths and the actual recovery identity roster. Unneeded ordinary modules
    # and test/dev material must not become raw data.
    import fnmatch
    import types
    from unittest.mock import patch
    package = ROOT / "src/dcent_toolbox"
    captured = {}

    def collect(name, include_py_files=False, includes=None):
        assert name == "dcent_toolbox"
        selected = []
        for path in package.rglob("*"):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            relative = path.relative_to(package).as_posix()
            if path.suffix in (".py", ".pyc") and not include_py_files:
                continue
            if includes is not None and not any(fnmatch.fnmatchcase(relative, pattern) for pattern in includes):
                continue
            selected.append((str(path), str(Path("dcent_toolbox") / Path(relative).parent)))
        return selected

    def analysis(*args, **kwargs):
        captured.update(kwargs)
        return types.SimpleNamespace(pure=[], scripts=[], binaries=[], datas=kwargs["datas"])

    hooks = types.ModuleType("PyInstaller.utils.hooks")
    hooks.collect_data_files = collect
    hooks.collect_submodules = lambda name: []
    hooks.copy_metadata = lambda name: []
    with patch.dict(sys.modules, {"PyInstaller.utils.hooks": hooks}):
        namespace = {"SPECPATH": str(NATIVE), "Analysis": analysis,
                     "PYZ": lambda *a, **k: None, "EXE": lambda *a, **k: None,
                     "COLLECT": lambda *a, **k: None}
        exec(compile((NATIVE / "dcent.spec").read_text(), str(NATIVE / "dcent.spec"), "exec"), namespace)
    raw_python = {Path(source).relative_to(package).as_posix()
                  for source, _ in captured["datas"] if source.endswith(".py")}
    expected = {p.relative_to(package).as_posix() for folder in ("_tools", "_s19k_backup")
                for p in (package / folder).glob("*.py")}
    # Derive the critical roster from the real CLI, so a new runtime identity
    # dependency cannot silently break startup in the next frozen executable.
    from dcent_toolbox.cli.commands import flash
    for component in flash._collect_factory_recovery_components():
        module = sys.modules[component["module"]]
        expected.add(Path(module.__file__).relative_to(package).as_posix())
    assert raw_python == expected
    assert "_tools/stratum_proxy.py" in raw_python
    assert "_s19k_backup/s19k_nand_env_crc.py" in raw_python
    assert "cli/app.py" not in raw_python


def test_root_workflow_builds_and_installs_on_all_three_clean_runners():
    source = (ROOT.parents[1] / ".github/workflows/dcent-toolbox-native.yml").read_text()
    assert source.count("os: windows-2025") == 2
    assert source.count("os: macos-15-intel") == 2
    assert source.count("os: macos-15\n") == 2
    assert "sudo installer -pkg" in source and "/VERYSILENT" in source
    assert "needs: build" in source and "actions/download-artifact@" in source
    assert "UNSIGNED" in source and "contents: read" in source
