"""Real generated CV applier shell/tar control flow in ordinary fixture paths.

Only killall/mount/umount are modeled. The shipped generated script, /bin/sh,
real tar extraction and synthetic executable init scripts actually run when
Root later executes these tests. No host /, block device, miner or daemon is
an execution target. Success means application/init exit status, never hashing.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import shlex
import subprocess
import tarfile

import pytest

from dcent_toolbox.core import cv_overlay_package as cop


@dataclass
class ApplierFixture:
    root: Path
    stage: Path
    script: Path
    service_log: Path
    operation_log: Path
    entry: bytes
    manifest: dict

    def run(self):
        env = dict(os.environ, LC_ALL="C")
        for key in ("TAR_OPTIONS", "GZIP", "GZIP_OPT", "ENV", "BASH_ENV"):
            env.pop(key, None)
        return subprocess.run(["/bin/sh", str(self.script)], cwd=self.root,
                              env=env, capture_output=True, text=True, timeout=15)

    def services(self):
        return self.service_log.read_text().splitlines() if self.service_log.exists() else []


def service_bytes(name, exit_code, log):
    return ("#!/bin/sh\n"
            "[ \"${1:-}\" = start ] || exit 64\n"
            "printf '%s\\n' " + shlex.quote(name) + " >> " + shlex.quote(str(log)) + "\n"
            "exit " + str(exit_code) + "\n").encode()


def fixture_applier(tmp_path, *, services=()):
    root = tmp_path / "ordinary fixture root"
    stage = root / "nvdata/dcentos"
    stage.mkdir(parents=True)
    (root / "etc/init.d").mkdir(parents=True)
    (root / "config-stock").mkdir()
    (root / "config").mkdir()
    (root / "dev").mkdir()
    (root / "dev/modeled-p5").write_bytes(b"ordinary fixture file, not a block device\n")
    service_log = root / "service-calls.log"
    operation_log = root / "modeled-system-calls.log"
    payload = tmp_path / "payload"
    (payload / "etc/dcentos").mkdir(parents=True)
    (payload / "etc/dcentos/board_target").write_text(cop.BOARD_TARGET_CV + "\n")
    (payload / "etc/dcentos/application-marker").write_bytes(b"applied fixture payload\n")
    (payload / "etc/init.d").mkdir(parents=True)
    for name, code, mode in services:
        assert re.fullmatch(r"S(?:37|46|82)[A-Za-z0-9_-]+", name)
        service = payload / "etc/init.d" / name
        service.write_bytes(service_bytes(name, code, service_log))
        service.chmod(mode)
    out = tmp_path / "runtime-package.tar.gz"
    package = cop.build_cv_overlay_package(payload, out, version="fixture-only")
    with tarfile.open(out, "r:gz") as archive:
        entry = archive.extractfile(cop.ENTRY_SCRIPT).read()
        overlay = archive.extractfile(cop.OVERLAY_PAYLOAD_NAME).read()
    assert hashlib.sha256(entry).hexdigest() == package.manifest["boot_script_sha256"]
    assert entry == cop._BOOT_SCRIPT_TEMPLATE.encode("utf-8")
    (stage / cop.OVERLAY_PAYLOAD_NAME).write_bytes(overlay)

    # Substitute only explicit absolute path sites in the actual shipped script.
    # Keep $DCENT_ROOT/config inside the already redirected stage root.
    text = entry.decode("utf-8")
    assert text.count("DCENT_ROOT=" + cop.STAGE_ROOT) == 1
    text = text.replace("DCENT_ROOT=" + cop.STAGE_ROOT,
                        "DCENT_ROOT=" + shlex.quote(str(stage)), 1)
    assert text.count("-C /") == 1
    text = text.replace("-C /", '-C "$DCENT_TEST_ROOT"', 1)
    substitutions = {
        "/dev/mmcblk0p5": '"$DCENT_TEST_ROOT/dev/modeled-p5"',
        "/etc/init.d": '"$DCENT_TEST_ROOT/etc/init.d"',
        "/config-stock": '"$DCENT_TEST_ROOT/config-stock"',
        "/config": '"$DCENT_TEST_ROOT/config"',
    }
    pattern = r'/dev/mmcblk0p5|/etc/init\.d|(?<![A-Za-z0-9_])/(?:config-stock|config)(?=[/\s;"\']|$)'
    text = re.sub(pattern, lambda match: substitutions[match.group(0)], text)
    assert '/dev/mmcblk0p5' not in text
    assert 'in /etc/init.d/S37*' not in text
    assert ' -C /' not in text
    assert '"$DCENT_ROOT/config"' in text
    prefix = "#!/bin/sh\nDCENT_TEST_ROOT=" + shlex.quote(str(root)) + "\n"
    prefix += "DCENT_TEST_OPERATIONS=" + shlex.quote(str(operation_log)) + "\n"
    for command in ("killall", "mount", "umount"):
        prefix += command + "() { printf '%s\\n' \"modeled:" + command + ":$*\" >> \"$DCENT_TEST_OPERATIONS\"; }\n"
    script = tmp_path / "generated-applier-in-fixture.sh"
    script.write_text(prefix + text)
    return ApplierFixture(root, stage, script, service_log, operation_log,
                          entry, dict(package.manifest))


def test_data_only_overlay_application_keeps_its_valid_success(tmp_path):
    case = fixture_applier(tmp_path)
    result = case.run()
    assert result.returncode == 0, result.stderr
    assert (case.root / "etc/dcentos/application-marker").read_bytes() == b"applied fixture payload\n"
    assert case.services() == []
    assert "dcent-cv-overlay: applied (volatile;" in result.stdout


def test_successful_selected_init_scripts_run_in_existing_glob_order(tmp_path):
    names = ("S37fixture", "S46fixture", "S82fixture")
    case = fixture_applier(tmp_path, services=[(name, 0, 0o755) for name in names])
    result = case.run()
    assert result.returncode == 0, result.stderr
    assert case.services() == list(names)
    assert "dcent-cv-overlay: applied (volatile;" in result.stdout


def test_nonexecutable_selected_name_is_not_a_required_start_attempt(tmp_path):
    case = fixture_applier(tmp_path, services=[("S82not_executable", 23, 0o644)])
    result = case.run()
    assert result.returncode == 0, result.stderr
    assert (case.root / "etc/init.d/S82not_executable").is_file()
    assert case.services() == []


def test_failed_real_tar_stops_before_preexisting_fixture_service(tmp_path):
    case = fixture_applier(tmp_path)
    old = case.root / "etc/init.d/S82preexisting"
    old.write_bytes(service_bytes(old.name, 0, case.service_log))
    old.chmod(0o755)
    (case.stage / cop.OVERLAY_PAYLOAD_NAME).write_bytes(b"not a gzip or tar archive\n")
    result = case.run()
    assert result.returncode != 0
    assert "overlay extraction failed" in result.stderr
    assert "dcent-cv-overlay: applied (volatile;" not in result.stdout
    assert case.services() == []


def test_partial_real_tar_extraction_is_reported_as_failure(tmp_path):
    case = fixture_applier(tmp_path)
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, body in (("first-marker", b"first complete member\n"),
                           ("partial-member", b"x" * 4096)):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(body))
    # First header+data take1024 bytes. Keep the next header and only64 of its
    # claimed4096-byte body, inside a valid gzip stream: real tar must fail.
    (case.stage / cop.OVERLAY_PAYLOAD_NAME).write_bytes(gzip.compress(output.getvalue()[:1600], mtime=0))
    result = case.run()
    assert (case.root / "first-marker").read_bytes() == b"first complete member\n"
    assert result.returncode != 0
    assert "overlay extraction failed" in result.stderr
    assert "dcent-cv-overlay: applied (volatile;" not in result.stdout
    assert case.services() == []


@pytest.mark.parametrize("prefix", ["S37", "S46", "S82"])
def test_attempted_selected_service_failure_stops_later_starts(tmp_path, prefix):
    failing = prefix + "a_fail"
    later = prefix + "z_later"
    case = fixture_applier(tmp_path, services=[(failing, 23, 0o755), (later, 0, 0o755)])
    result = case.run()
    assert (case.root / "etc/dcentos/application-marker").is_file()
    assert result.returncode != 0
    assert "service start failed:" in result.stderr
    assert failing in result.stderr
    assert "dcent-cv-overlay: applied (volatile;" not in result.stdout
    assert case.services() == [failing]


def test_generated_entry_bytes_are_bound_by_the_package_manifest(tmp_path):
    case = fixture_applier(tmp_path)
    assert hashlib.sha256(case.entry).hexdigest() == case.manifest["boot_script_sha256"]
    assert case.manifest["authorizes_execution"] is False
    assert case.manifest["persistence_model"] == "volatile-rootfs-runtime-overlay"
