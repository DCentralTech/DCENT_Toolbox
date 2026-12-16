"""Real package/CLI reproduction; synthetic ELF metadata and labelled shell plumbing.

No synthetic ELF is executed. Shell fakes test only the rendered entry contract.
Root separately supplies the genuine compiled ARM64 daemon for CPU/ABI execution.
"""
from __future__ import annotations
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile

import pytest

from dcent_toolbox.core import cv_diagnostic_runtime_package as runtime
from dcent_toolbox.core import cv_overlay_package as overlay
from dcent_toolbox.core import cv_minerfs_startup_artifact as startup
from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from tests.test_cv_full_p3_minerfs_artifact_cli import (
    source, _file_args, _load_args, _parse, _prepare_argv, _common_argv, _build_args,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def elf(*, machine=183, kind=2, interpreter=False, needed=False, dynamic=False):
    """Original structurally valid ELF metadata fixture, never CPU-executed."""
    programs = [(1, 5, 0, 0x400000, 0, 512, 512, 4096)]
    if interpreter:
        programs.append((3, 4, 384, 0, 0, 16, 16, 1))
    if needed or dynamic:
        programs.append((2, 4, 400, 0x400190, 0, 32, 32, 8))
    data = bytearray(512)
    data[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", data, 16, kind, machine, 1, 0x400100,
                     64, 0, 0, 64, 56, len(programs), 0, 0, 0)
    for index, program in enumerate(programs):
        struct.pack_into("<IIQQQQQQ", data, 64 + 56 * index, *program)
    if needed or dynamic:
        struct.pack_into("<qQqQ", data, 400, 1 if needed else 0x6ffffffb, 0, 0, 0)
    return bytes(data)


@pytest.fixture
def daemon(tmp_path):
    path = tmp_path / "actual-input-elf-metadata-fixture"
    path.write_bytes(elf())
    return path


def unpack(package):
    with tarfile.open(fileobj=io.BytesIO(package.archive), mode="r:gz") as archive:
        return {item.name: (archive.extractfile(item).read(), item.mode)
                for item in archive.getmembers() if item.isfile()}


def package(data=None, **changes):
    data = elf() if data is None else data
    return runtime.build_cv_diagnostic_runtime_package(daemon=data, daemon_sha256=sha(data), **changes)


def profile(**changes):
    result = dict(profile="s19kpro-cv-bhb56", sysfs_root="/sys",
                  output_provider="class/pwm/output", capture_provider="class/pwm/capture",
                  fan_map=[3, 1, 0, 2])
    result.update(changes)
    return json.dumps(result).encode()


def test_real_archive_supplies_the_exact_consumed_hook_path_and_pinned_daemon():
    built = package()
    files = unpack(built)
    assert files["dcentos/bin/dcentrald"] == (elf(), 0o755)
    entry, mode = files["dcentos/" + overlay.ENTRY_SCRIPT]
    assert mode == 0o755
    assert built.manifest["startup_entry"] == overlay.STAGE_ROOT + "/" + overlay.ENTRY_SCRIPT
    assert built.manifest["stage_root"] == "/nvdata/dcentos"
    assert built.manifest["extraction_root"] == "/nvdata"
    assert b"--version" in entry and b"--help" in entry
    assert all(item not in entry for item in (b"killall", b"mount --bind", b"/config-stock", b"set_speed", b"/dev/mem"))
    assert built.manifest["mode"] == "diagnostic-only"
    assert built.manifest["mining_started"] is False
    assert built.manifest["cv_asic_hal_ready"] is False
    assert built.manifest["on_device_runtime_authentication"] is False


def test_archive_and_every_mode_and_checksum_are_reproducible():
    a, b = package(), package()
    assert a.archive == b.archive
    files = unpack(a)
    sums = files["dcentos/SHA256SUMS"][0].decode().splitlines()
    for line in sums:
        digest, name = line.split("  ", 1)
        assert digest == sha(files["dcentos/" + name][0])
    with tarfile.open(fileobj=io.BytesIO(a.archive), mode="r:gz") as archive:
        for item in archive.getmembers():
            assert item.uid == item.gid == item.mtime == 0
            assert item.name.startswith("dcentos") and not item.issym() and not item.islnk()
            assert ".." not in Path(item.name).parts and not item.name.startswith("/")


@pytest.mark.parametrize("data", [elf(machine=40), elf(interpreter=True), elf(needed=True),
                                  b"#!/bin/sh\nexit 0\n", elf()[:70]])
def test_actual_factory_refuses_wrong_abi_loader_dependencies_or_marker_substitute(data):
    with pytest.raises(runtime.CvDiagnosticRuntimeError):
        package(data)


def test_static_pie_dynamic_metadata_without_loader_or_needed_is_supported():
    result = package(elf(kind=3, dynamic=True))
    assert result.manifest["daemon_elf"]["type"] == 3
    assert result.manifest["daemon_elf"]["dt_needed"] is False


@pytest.mark.parametrize("digest", ["0" * 64, "A" * 64, "", None])
def test_actual_daemon_pin_is_required(digest):
    with pytest.raises(runtime.CvDiagnosticRuntimeError, match="SHA-256"):
        runtime.build_cv_diagnostic_runtime_package(daemon=elf(), daemon_sha256=digest)


def test_manual_fan_binary_and_explicit_profile_are_consumed_but_never_automatic():
    built = package(fan_diagnostic=elf(), fan_diagnostic_sha256=sha(elf()), fan_profile=profile())
    files = unpack(built)
    entry = files["dcentos/" + overlay.ENTRY_SCRIPT][0]
    manual = files["dcentos/scripts/dcent_fan_manual.sh"][0]
    assert b"cv-fan-diagnostic" not in entry and b"dcent_fan_manual" not in entry
    assert b"--acknowledge-kernel-capture" in manual
    assert b"--fan-map 3,1,0,2" in manual
    assert built.manifest["manual_fan_diagnostic"]["automatic_execution"] is False
    assert built.manifest["manual_fan_diagnostic"]["hardware_custody_qualified"] is False


@pytest.mark.parametrize("changes", [dict(fan_diagnostic=elf()),
    dict(fan_diagnostic_sha256=sha(elf())), dict(fan_profile=profile())])
def test_partial_manual_diagnostic_selection_is_refused(changes):
    with pytest.raises(runtime.CvDiagnosticRuntimeError, match="all required"):
        package(**changes)


@pytest.mark.parametrize("config", [profile(fan_map=[0, 0, 2, 3]),
    profile(output_provider="../escape"), profile(profile="unproved-s23"),
    profile(sysfs_root="relative")])
def test_manual_profile_never_guesses_mapping_or_new_hardware(config):
    with pytest.raises(runtime.CvDiagnosticRuntimeError):
        package(fan_diagnostic=elf(), fan_diagnostic_sha256=sha(elf()), fan_profile=config)


def test_new_entry_pin_is_truthful_and_requires_explicit_strict_bridge_input(source):
    entry_pin = sha(package().files[overlay.ENTRY_SCRIPT][0])
    original = source["startup"]
    chosen = overlay.build_cv_minerfs_startup_payload(source["original"], capacity_bytes=source["capacity"],
        expected_staged_entry_sha256=entry_pin)
    assert chosen.image == original.image
    assert chosen.manifest["required_staged_entry_sha256"] == entry_pin
    assert original.manifest["required_staged_entry_sha256"] != entry_pin
    without = dict(chosen.manifest); del without["required_staged_entry_sha256"]
    assert {k: v for k, v in original.manifest.items() if k != "required_staged_entry_sha256"} == without
    with pytest.raises(tx.CvEmmcTransactionError, match="source-derived"):
        tx.build_cv_minerfs_startup_install_artifact(chosen, **_build_args(source))
    artifact, receipt = tx.build_cv_minerfs_startup_install_artifact(chosen,
        **_build_args(source), expected_staged_entry_sha256=entry_pin)
    assert receipt["startup_manifest"]["required_staged_entry_sha256"] == entry_pin
    assert artifact.payloads["minerfs"].startswith(source["first"])
    component = overlay.build_cv_minerfs_startup_payload_from_cimg(source["component"],
        capacity_bytes=source["capacity"], expected_staged_entry_sha256=entry_pin)
    assert component.manifest["required_staged_entry_sha256"] == entry_pin


@pytest.mark.parametrize("pin", ["", "A" * 64, "g" * 64, 23])
def test_new_explicit_entry_pin_syntax_is_strict(source, pin):
    with pytest.raises(overlay.PayloadContractError, match="staged entry SHA"):
        overlay.build_cv_minerfs_startup_payload(source["original"],
            capacity_bytes=source["capacity"], expected_staged_entry_sha256=pin)


def diag_argv(daemon):
    return ["--diagnostic-daemon", str(daemon), "--diagnostic-daemon-sha256", sha(daemon.read_bytes())]


def test_registered_package_cli_jointly_prepares_and_inspects_real_files(source, daemon, tmp_path, capsys):
    output = tmp_path / "published"
    args = _parse(_prepare_argv(source, output) + diag_argv(daemon) + ["--stock-cimg", str(source["cimg"])])
    assert args.func(args) == 0
    prepared = json.loads(capsys.readouterr().out)
    assert prepared["state"] == "offline-diagnostic-runtime-verified"
    assert prepared["stage_root"] == "/nvdata/dcentos"
    args = _parse(["inspect", str(output)] + _common_argv(source) + diag_argv(daemon) + ["--stock-cimg", str(source["cimg"])])
    assert args.func(args) == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["binding"] == prepared["binding"]
    runtime_binding = inspected["binding"]["diagnostic_runtime"]
    hook = inspected["binding"]["raw_bridge"]["startup_manifest"]
    assert runtime_binding["runtime_entry_sha256"] == hook["required_staged_entry_sha256"]
    assert runtime_binding["runtime_archive_sha256"] == sha((output / runtime.ARCHIVE_FILE).read_bytes())
    assert runtime_binding["startup_manifest_sha256"] == sha(startup._json(hook))
    assert runtime_binding["on_device_runtime_authentication"] is False
    assert inspected["device_contact"] == inspected["network_contact"] == "none"


@pytest.mark.parametrize("which", [runtime.ARCHIVE_FILE, runtime.RUNTIME_BINDING_FILE])
def test_joint_inspection_rejects_saved_runtime_corruption(source, daemon, tmp_path, which):
    output = tmp_path / "published"
    runtime.prepare_cv_minerfs_diagnostic_artifact(output_dir=output,
        diagnostic_daemon=daemon, diagnostic_daemon_sha256=sha(daemon.read_bytes()), **_file_args(source))
    path = output / which; data = path.read_bytes(); path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    with pytest.raises(runtime.CvDiagnosticRuntimeError, match="differs"):
        runtime.load_cv_minerfs_diagnostic_artifact(output, diagnostic_daemon=daemon,
            diagnostic_daemon_sha256=sha(daemon.read_bytes()), **_load_args(source))


def test_cli_cannot_silently_inspect_runtime_artifact_as_legacy_three_files(source, daemon, tmp_path, capsys):
    output = tmp_path / "published"
    runtime.prepare_cv_minerfs_diagnostic_artifact(output_dir=output,
        diagnostic_daemon=daemon, diagnostic_daemon_sha256=sha(daemon.read_bytes()), **_file_args(source))
    args = _parse(["inspect", str(output)] + _common_argv(source))
    assert args.func(args) == 2
    assert "pinned inputs" in json.loads(capsys.readouterr().out)["error"]


def test_daemon_input_change_and_symlink_and_existing_output_are_refused(source, daemon, tmp_path):
    output = tmp_path / "published"; expected = sha(daemon.read_bytes())
    runtime.prepare_cv_minerfs_diagnostic_artifact(output_dir=output,
        diagnostic_daemon=daemon, diagnostic_daemon_sha256=expected, **_file_args(source))
    before = {p.name: p.read_bytes() for p in output.iterdir()}
    with pytest.raises(startup.CvMinerfsArtifactError, match="already exists"):
        runtime.prepare_cv_minerfs_diagnostic_artifact(output_dir=output,
            diagnostic_daemon=daemon, diagnostic_daemon_sha256=expected, **_file_args(source))
    assert before == {p.name: p.read_bytes() for p in output.iterdir()}
    daemon.write_bytes(elf(kind=3))
    with pytest.raises(runtime.CvDiagnosticRuntimeError, match="SHA-256"):
        runtime.load_cv_minerfs_diagnostic_artifact(output, diagnostic_daemon=daemon,
            diagnostic_daemon_sha256=expected, **_load_args(source))
    alias = tmp_path / "alias"; alias.symlink_to(daemon)
    with pytest.raises(startup.CvMinerfsArtifactError, match="regular file"):
        runtime.prepare_cv_minerfs_diagnostic_artifact(output_dir=tmp_path / "new",
            diagnostic_daemon=alias, diagnostic_daemon_sha256=sha(daemon.read_bytes()), **_file_args(source))


def shell_contract(tmp_path, body):
    """Explicit shell fake; bypasses no production ELF acceptance path."""
    stage = tmp_path / "stage with spaces"; (stage / "bin").mkdir(parents=True)
    (stage / "config").mkdir(); (stage / "scripts").mkdir()
    fake = b"#!/bin/sh\n" + body
    (stage / "bin/dcentrald").write_bytes(fake)
    config = b'{"mode":"shell-contract-fixture-only"}\n'
    (stage / "config/diagnostic.json").write_bytes(config)
    entry = stage / overlay.ENTRY_SCRIPT
    entry.write_bytes(runtime._entry_script(sha(fake), sha(config)))
    return stage, entry


def contract_run(stage, entry, request, *, env=None, emulator=None, timeout=20):
    """Execute only labelled shell plumbing; retain then clean its private report."""
    argv = ["/bin/sh", str(entry), "--stage-root", str(stage)]
    if emulator is not None:
        argv += ["--emulator", str(emulator)]
    result = subprocess.run(argv, env=env, capture_output=True, timeout=timeout)
    match = re.search(rb"report=([^\r\n]+)", result.stdout + result.stderr)
    assert match is not None, result.stderr
    report = Path(os.fsdecode(match.group(1)))
    assert report.parent == Path("/tmp") and report.name.startswith("dcentos-diagnostic.")
    assert report.stat().st_mode & 0o777 == 0o700
    request.addfinalizer(lambda: shutil.rmtree(report, ignore_errors=True))
    return result, report


def test_rootless_entry_executes_exact_info_arguments_in_clean_environment_and_emits_report(tmp_path, request):
    stage, entry = shell_contract(tmp_path, b'''[ "$#" -eq 1 ] || exit 9
[ -z "${DCENT_CONTRACT_LEAK:-}" ] || exit 8
case "$1" in --version) echo 'contract-only daemon version' ;; --help) echo 'contract-only help' ;; *) exit 7 ;; esac
''')
    result, report = contract_run(stage, entry, request,
        env={**os.environ, "DCENT_CONTRACT_LEAK": "must disappear"})
    assert result.returncode == 0, result.stderr
    assert b"mode=diagnostic-only" in result.stdout and b"mining_started=false" in result.stdout
    assert (report / "version.txt").read_text().strip() == "contract-only daemon version"
    assert (report / "help.txt").read_text().strip() == "contract-only help"
    assert b"hardware_control=none" in (report / "inventory.txt").read_bytes()


def test_entry_checks_the_actual_private_copy_digest_before_execution(tmp_path, request):
    stage, entry = shell_contract(tmp_path, b"echo should-not-run\n")
    (stage / "bin/dcentrald").write_bytes(b"#!/bin/sh\necho changed\n")
    result, report = contract_run(stage, entry, request)
    assert result.returncode == 2 and b"daemon SHA-256 differs" in result.stderr
    assert not (report / "version.txt").exists()


def test_entry_one_shot_timeout_is_a_failure_not_a_stock_init_wait(tmp_path, request):
    stage, entry = shell_contract(tmp_path, b"sleep 30\n")
    result, report = contract_run(stage, entry, request, timeout=15)
    assert result.returncode == 2 and b"bounded --version failed" in result.stderr
    assert not (report / "help.txt").exists()


def test_entry_one_shot_output_is_bounded_and_excess_output_is_failure(tmp_path, request):
    stage, entry = shell_contract(tmp_path, b"while :; do printf '%2048s' ''; done\n")
    result, report = contract_run(stage, entry, request, timeout=15)
    assert result.returncode == 2 and b"bounded --version failed" in result.stderr
    version = report / "version.txt"
    assert 0 < version.stat().st_size <= 65536
    assert not (report / "help.txt").exists()


def test_explicit_manual_emulator_is_passed_the_private_binary_and_exact_info_args(tmp_path, request):
    stage, entry = shell_contract(tmp_path, b"printf 'contract-only:%s\\n' \"$1\"\n")
    emulator = tmp_path / "manual emulator fixture"
    emulator.write_bytes(b"#!/bin/sh\n[ \"$#\" -eq 2 ] || exit 9\nexec \"$@\"\n")
    emulator.chmod(0o755)
    result, report = contract_run(stage, entry, request, emulator=emulator)
    assert result.returncode == 0, result.stderr
    assert (report / "version.txt").read_text().strip() == "contract-only:--version"
    assert (report / "help.txt").read_text().strip() == "contract-only:--help"


def test_manual_fan_entry_requires_explicit_acknowledgement_without_opening_hardware(tmp_path):
    built = package(fan_diagnostic=elf(), fan_diagnostic_sha256=sha(elf()), fan_profile=profile())
    script = tmp_path / "manual.sh"; script.write_bytes(built.files["scripts/dcent_fan_manual.sh"][0])
    result = subprocess.run(["/bin/sh", str(script)], capture_output=True, timeout=5)
    assert result.returncode == 2 and b"Manual only" in result.stderr


def test_removed_output_parent_override_cannot_reintroduce_intermediate_directory_custody(tmp_path):
    stage, entry = shell_contract(tmp_path, b"echo must-not-run\n")
    untrusted_parent = tmp_path / "supplied-output-parent"
    result = subprocess.run(["/bin/sh", str(entry), "--stage-root", str(stage),
                             "--output-root", str(untrusted_parent)], capture_output=True, timeout=5)
    assert result.returncode == 2
    assert not untrusted_parent.exists()


def test_non_ascii_expansion_is_refused_before_any_output_publication(source, daemon, tmp_path):
    config = json.loads(profile())
    config["sysfs_root"] = "/" + "é" * 30000
    raw = json.dumps(config, ensure_ascii=False).encode("utf-8")
    assert len(raw) < runtime.MAX_CONFIG_BYTES
    assert len(startup._json(config)) > runtime.MAX_CONFIG_BYTES
    profile_file = tmp_path / "profile.json"; profile_file.write_bytes(raw)
    diagnostic = tmp_path / "diagnostic"; diagnostic.write_bytes(elf())
    output = tmp_path / "never-published"
    with pytest.raises(runtime.CvDiagnosticRuntimeError, match="canonical fan profile"):
        runtime.prepare_cv_minerfs_diagnostic_artifact(output_dir=output,
            diagnostic_daemon=daemon, diagnostic_daemon_sha256=sha(daemon.read_bytes()),
            fan_diagnostic=diagnostic, fan_diagnostic_sha256=sha(diagnostic.read_bytes()),
            fan_profile=profile_file, **_file_args(source))
    assert not output.exists()


def test_small_non_ascii_manual_profile_joint_roundtrip_is_supported(source, daemon, tmp_path):
    config = json.loads(profile()); config["sysfs_root"] = "/sys/é"
    raw = json.dumps(config, ensure_ascii=False).encode("utf-8")
    profile_file = tmp_path / "profile.json"; profile_file.write_bytes(raw)
    diagnostic = tmp_path / "diagnostic"; diagnostic.write_bytes(elf(kind=3, dynamic=True))
    selected = dict(diagnostic_daemon=daemon, diagnostic_daemon_sha256=sha(daemon.read_bytes()),
                    fan_diagnostic=diagnostic, fan_diagnostic_sha256=sha(diagnostic.read_bytes()),
                    fan_profile=profile_file)
    output = tmp_path / "published"
    artifact, binding = runtime.prepare_cv_minerfs_diagnostic_artifact(
        output_dir=output, **selected, **_file_args(source))
    loaded, reproduced = runtime.load_cv_minerfs_diagnostic_artifact(output, **selected, **_load_args(source))
    assert loaded.manifest_sha256 == artifact.manifest_sha256
    assert reproduced == binding
    declaration = reproduced["diagnostic_runtime"]["runtime_manifest"]["manual_fan_diagnostic"]["profile_declaration"]
    assert declaration == config
