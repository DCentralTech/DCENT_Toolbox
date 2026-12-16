"""Real TEST Ed25519/ext4 controls; firmware root reader is an explicit stub.

These tests qualify update composition/authentication boundaries. Actual current
firmware root/boot/ELF and modeled startup use separately retained real images.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import current_am2_sd_layout as am2_layout
from dcent_toolbox.core import current_native_release as native
from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as update
from dcent_toolbox.core import native_sd_journey as journey
from dcent_toolbox.core import zynq_native_sd_card as zynq

IDENTITY = "43a863bb-7b34-58fe-bbad-7110a4d397d2"
TARGET = "am1-s9i"
OFFSET = 2 * 1024**2
tools = pytest.mark.skipif(os.name != "posix" or any(not shutil.which(name) for name in
    ("mke2fs", "debugfs", "e2fsck")), reason="Linux e2fsprogs ordinary-file fixture required")


@pytest.mark.parametrize("target", ("am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"))
def test_bm1397_geometry_migration_uses_the_prior_exact_data_offset(target):
    full = zynq.geometry(target)
    compact = am2_layout.compact_bm1397_geometry(target)
    assert full["data_uuid"] == compact["data_uuid"]
    assert compact["image_bytes"] == 127_926_272
    assert compact["data_offset"] == 118784 * 512
    for carried, incoming in ((compact, full), (full, compact)):
        prior_mbr, source_mbr = native.native_mbr(carried), native.native_mbr(incoming)
        assert media.used_snapshot_data_offset(
            prior_mbr, source_mbr, incoming["data_offset"], target=target
        ) == carried["data_offset"]
        corrupt = bytearray(prior_mbr)
        corrupt[486] ^= 1  # Start sector of the last partition.
        with pytest.raises(ValueError, match="matching MBR"):
            media.used_snapshot_data_offset(bytes(corrupt), source_mbr, incoming["data_offset"], target=target)
        with pytest.raises(ValueError, match="matching MBR"):
            media.used_snapshot_data_offset(prior_mbr, source_mbr, incoming["data_offset"], target="am2-s19pro")


@pytest.mark.skipif(not hasattr(os, "O_PATH"), reason="ordinary Linux descriptor custody required")
def test_compact_prior_descriptor_hashes_its_actual_data_extent(tmp_path):
    target = "am2-s17p"
    compact, full = am2_layout.compact_bm1397_geometry(target), zynq.geometry(target)
    prior_mbr = native.native_mbr(compact)
    original = tmp_path / "compact.img"
    with original.open("xb") as stream:
        stream.write(prior_mbr)
        stream.seek(compact["data_offset"])
        stream.write(b"retained settings")
        stream.truncate(compact["image_bytes"])
    directory = update.custody._Directory(tmp_path)
    try:
        snapshot = update._UsedSnapshot(
            directory, original.name, native.native_mbr(full), full["data_offset"], target=target,
        )
        try:
            assert snapshot.data_offset == compact["data_offset"]
            assert snapshot.read_region(snapshot.data_offset, 17) == b"retained settings"
            assert snapshot.row()["selected_regions"][1]["offset"] == compact["data_offset"]
            snapshot.check()
        finally:
            snapshot.close()
    finally:
        directory.close()


def invoke(args):
    result = subprocess.run(args, check=True, capture_output=True, timeout=30,
                            env={**os.environ, "E2FSPROGS_FAKE_TIME": "1700000000"})
    assert len(result.stdout) + len(result.stderr) < 65536
    return result


def file_pin(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for body in iter(lambda: stream.read(1024**2), b""):
            digest.update(body)
    return {"bytes": path.stat().st_size, "sha256": digest.hexdigest()}


@pytest.fixture(scope="module")
def pristine():
    if not shutil.which("mke2fs"):
        pytest.skip("ordinary-file mke2fs fixture unavailable")
    with tempfile.TemporaryDirectory(prefix="dcent-update-TEST-pristine-") as temporary:
        path = Path(temporary) / "data.ext4"
        with path.open("wb") as stream:
            stream.truncate(media.DATA_BYTES)
        invoke([shutil.which("mke2fs"), "-q", "-F", "-t", "ext4", "-b", "4096", "-I", "256",
            "-N", "4096", "-m", "0", "-U", IDENTITY, "-L", "DCENT_SD_DATA", "-O",
            "none,has_journal,extent,filetype,sparse_super,large_file,extra_isize", "-E",
            "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed=" + IDENTITY, str(path)])
        raw = path.read_bytes()
        assert media.data_reader(raw, IDENTITY)[1]["namespace_and_allocations_verified"]
        yield raw


@pytest.fixture
def authored(pristine, monkeypatch):
    private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = private.public_key()
    monkeypatch.setattr(install, "_load_release_pubkey_bytes", lambda: public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    @contextmanager
    def make(*, override=False, pending=False, change_old_boot=True,
             snapshot_capacity=None, nonzero_tail=False, supervisor=None, native_profile=None,
             root_artifact=None, compat=None):
        with tempfile.TemporaryDirectory(prefix="dcent-update-TEST-case-") as temporary:
            root = Path(temporary)
            inputs, previous, jobs = root / "release", root / "used", root / "jobs"
            for item in (inputs, previous, jobs):
                item.mkdir(mode=0o700)
            image = inputs / "release.img"
            prefix = bytearray(OFFSET)
            for index, (start, count, kind) in enumerate(((2048, 2048, 0x0c), (4096, 131072, 0x83))):
                struct.pack_into("<B3sB3sII", prefix, 446 + 16 * index, 128 if index == 0 else 0,
                                 b"\xfe\xff\xff", kind, b"\xfe\xff\xff", start, count)
            prefix[510:512] = b"\x55\xaa"
            if supervisor is not None:
                assert len(supervisor) < OFFSET - 16384
                prefix[16384:16384 + len(supervisor)] = supervisor
                if native_profile is None:
                    native_profile = (Path(__file__).with_name("fixtures") /
                                      "native-sd-S9i-storage.json").read_bytes()
                assert len(native_profile) < 16384
                prefix[65536:65536 + len(native_profile)] = native_profile
                if root_artifact is None:
                    root_artifact = json.loads((Path(__file__).with_name("fixtures") /
                                                "native-sd-S9i-root-artifact.json").read_bytes())
                artifact_bytes = media.encoded(root_artifact)
                prefix[98304:98304 + len(artifact_bytes)] = artifact_bytes
            raw = bytes(prefix) + pristine
            image.write_bytes(raw)
            document = {"schema": media.current_native_release.SCHEMA, "board_target": TARGET,
                "image": image.name, "version": "0.10.0", "channel": "beta",
                "partitions": [[2048, 2048, 0x0c], [4096, 131072, 0x83]],
                "artifacts": {"data.ext4": media.pin(pristine)}}
            Path(str(image) + ".manifest.json").write_bytes(media.encoded(document))
            Path(str(image) + ".sig").write_bytes(private.sign(raw))
            Path(str(image) + ".runtime-image.json").write_bytes(b"TEST-ONLY runtime fixture")
            Path(str(image) + ".runtime-image.sig").write_bytes(b"R" * 64)
            used_data = previous / "data.ext4"
            used_data.write_bytes(pristine)
            config = root / "saved.toml"
            config.write_bytes(b"# TEST saved operator configuration\n[mining]\nenabled=false\n")
            invoke([shutil.which("debugfs"), "-w", "-R", "write " + str(config) + " /dcentrald.toml", str(used_data)])
            if compat is not None:
                compat_path = root / "saved-compat"
                compat_path.write_bytes(compat)
                invoke([shutil.which("debugfs"), "-w", "-R", "write " + str(compat_path) + " /dcentos-compat", str(used_data)])
            prior_bytes = b"TEST-ONLY previous executable; not firmware\n" * 128
            if override:
                old = root / "old-daemon"
                old.write_bytes(prior_bytes)
                invoke([shutil.which("debugfs"), "-w", "-R", "write " + str(old) + " /dcentrald", str(used_data)])
                invoke([shutil.which("debugfs"), "-w", "-R", "set_inode_field /dcentrald mode 0100755", str(used_data)])
            if pending:
                invoke([shutil.which("debugfs"), "-w", "-R", "mkdir /.dcent-deploy-recovery", str(used_data)])
                invoke([shutil.which("debugfs"), "-w", "-R", "mkdir /.dcent-deploy-recovery/.deploy-lease", str(used_data)])
            old_prefix = bytearray(prefix)
            if change_old_boot:
                old_prefix[10000] = 123  # Unauthenticated old firmware is intentionally not copied.
            snapshot = previous / "used-card.img"
            snapshot.write_bytes(bytes(old_prefix) + used_data.read_bytes() + b"\0" * 4096)
            if snapshot_capacity is not None:
                assert snapshot_capacity >= snapshot.stat().st_size
                with snapshot.open("r+b") as stream:
                    stream.truncate(snapshot_capacity)
                    if nonzero_tail:
                        tail = b"TEST old unallocated tail bytes!\n"
                        stream.seek(snapshot_capacity - len(tail))
                        stream.write(tail)
            source_pins = {str(item): file_pin(item) for folder in (inputs, previous)
                           for item in folder.iterdir()}

            def fresh_reader(path, target, *, version, channel, pubkey):
                actual = Path(path).read_bytes()
                key = serialization.load_pem_public_key(Path(pubkey).read_bytes())
                try:
                    key.verify(Path(str(path) + ".sig").read_bytes(), actual)
                except InvalidSignature as error:
                    raise ValueError("TEST actual Ed25519 source authentication failed") from error
                assert actual == raw
                assert json.loads(Path(str(path) + ".manifest.json").read_bytes()) == document
                if (target, version, channel) != (TARGET, "0.10.0", "beta"):
                    raise ValueError("TEST exact release identity mismatch")
                report = dict(schema=media.current_native_release.SCHEMA, image_path=str(path),
                    image_bytes=len(actual), image_sha256=media.pin(actual)["sha256"],
                    board_target=target, version=version, channel=channel, data_uuid=IDENTITY,
                    hardware_recipe="board-default", runtime={"TEST": "root reader explicitly stubbed"},
                    runtime_manifest={"TEST": "runtime reader explicitly stubbed"},
                    qualified_full_candidate=True, release_authentication_verified=True,
                    physical_qualification="pending")
                if supervisor is not None:
                    class AuthenticatedRootStub:
                        def exists(self, name):
                            return name == "etc/dcentos/native-zynq-sd.json"

                        def read(self, name, maximum=128 * 1024):
                            # These bytes are inside the actual Ed25519 message;
                            # Squashfs/root inspection remains explicitly stubbed.
                            if name == "etc/init.d/S82dcentrald":
                                return actual[16384:16384 + len(supervisor)]
                            assert name == "etc/dcentos/native-zynq-sd.json"
                            return actual[65536:65536 + len(native_profile)]
                    report["daemon_selection"] = media.current_native_release.bundled_daemon_selection(
                        AuthenticatedRootStub(), target,
                        root_artifact=json.loads(actual[98304:98304 + len(artifact_bytes)]))
                return report

            monkeypatch.setattr(media.current_native_release, "validate_current_native_release", fresh_reader)
            yield dict(image=image, snapshot=snapshot, output=jobs / "prepared", source_pins=source_pins,
                       old_daemon=prior_bytes, pristine=pristine, used_data=used_data.read_bytes())
            assert all(file_pin(Path(name)) == value for name, value in source_pins.items())
    return make


def request(case):
    return dict(board_target=TARGET, action="update", image=case["image"],
                current_image=case["snapshot"], output=case["output"], release_version="0.10.0")


@tools
@pytest.mark.parametrize("override,source_is_folder", ((False, True), (True, False)))
def test_actual_ext4_signed_source_user_data_and_managed_override(authored, override, source_is_folder, monkeypatch):
    with authored(override=override) as case:
        selection = request(case)
        if source_is_folder:
            selection["image"] = case["image"].parent
        plan = journey.plan_native_sd(**selection)
        assert not case["output"].exists()
        result = journey.execute_native_sd(plan)
        assert result["publication"]["accepted"]
        assert result["data_preserved_byte_exact"] is (not override)
        assert result["managed_prior_override_archived"] is override
        image = Path(result["output_image"])
        assert image.read_bytes()[:OFFSET] == case["image"].read_bytes()[:OFFSET]
        assert image.read_bytes()[:OFFSET] != case["snapshot"].read_bytes()[:OFFSET]
        # Preparing uses Linux; reading a prepared bundle needs no Linux-only backend.
        with monkeypatch.context() as patch:
            patch.setattr(update.custody, "_backend_available", lambda: False)
            checked = install.inspect_current_sd_install(image, TARGET, version="0.10.0")
        assert checked["immutable_firmware_reconstructed_and_authenticated"]
        assert checked["operator_data_publisher_authenticated"] is False
        fs, report, names = media.data_reader(image.read_bytes()[OFFSET:], IDENTITY, require_bundled=True)
        assert fs.content(names[b"dcentrald.toml"]["inode"])[1].startswith(b"# TEST saved")
        assert b"dcentrald" not in names
        if override:
            archived = Path(str(image) + media.BACKUP_SUFFIX).read_bytes()
            assert media.decode_gzip(archived, len(case["old_daemon"])) == case["old_daemon"]
            assert len(result["tool_runs"]) == 2
            assert all(row["direct_child_reaped"] for row in result["tool_runs"])
            metadata = Path(str(image) + ".manifest.json")
            original_manifest = metadata.read_bytes()
            document = json.loads(original_manifest)
            inode = bytearray.fromhex(document["prior_override"]["inode_bytes_hex"])
            inode[0] ^= 1
            document["prior_override"]["inode_bytes_hex"] = inode.hex()
            metadata.write_bytes(media.encoded(document))
            with pytest.raises(ValueError, match="inode metadata disagrees"):
                install.inspect_current_sd_install(image, TARGET, version="0.10.0")
            metadata.write_bytes(original_manifest)
        else:
            assert image.read_bytes()[OFFSET:] == case["used_data"]
        pins = {p.name: media.pin(p.read_bytes()) for p in case["output"].iterdir()}
        with pytest.raises(ValueError):
            journey.execute_native_sd(plan)
        assert {p.name: media.pin(p.read_bytes()) for p in case["output"].iterdir()} == pins


@tools
@pytest.mark.parametrize("cause", ("immutable", "data-magic", "template-tail", "wrong-key"))
def test_derived_tampering_never_downgrades_to_historical(authored, monkeypatch, cause):
    with authored() as case:
        result = journey.execute_native_sd(journey.plan_native_sd(**request(case)))
        image = Path(result["output_image"])
        sidecar = Path(str(image) + ".manifest.json")
        document = json.loads(sidecar.read_bytes())
        if cause in ("immutable", "data-magic"):
            raw = bytearray(image.read_bytes())
            raw[10000 if cause == "immutable" else OFFSET + 1024 + 56] ^= 1
            image.write_bytes(raw)
            document["image_sha256"] = media.pin(raw)["sha256"]
            if cause == "data-magic":
                document["data"]["sha256"] = media.pin(raw[OFFSET:])["sha256"]
            sidecar.write_bytes(media.encoded(document))
        elif cause == "template-tail":
            path = Path(str(image) + media.TEMPLATE_SUFFIX)
            path.write_bytes(path.read_bytes() + b"\0")
        else:
            monkeypatch.setattr(install, "_load_release_pubkey_bytes", lambda: bytes(reversed(range(32))))
        with pytest.raises(ValueError):
            install.inspect_current_sd_install(image, TARGET, version="0.10.0")


@tools
def test_pending_existing_deploy_is_preserved_not_cleared(authored):
    with authored(pending=True) as case:
        with pytest.raises(ValueError, match="existing pending persistent-deploy recovery"):
            journey.plan_native_sd(**request(case))
        assert not case["output"].exists()


@tools
def test_missing_optional_e2fsprogs_never_mutates_inputs(authored, monkeypatch):
    with authored(override=True) as case:
        plan = journey.plan_native_sd(**request(case))
        monkeypatch.setattr(update.shutil, "which", lambda name: None)
        with pytest.raises(ValueError, match="Install e2fsprogs"):
            journey.execute_native_sd(plan)
        assert not case["output"].exists()


@tools
def test_larger_snapshot_capacity_nonzero_tail_bounded_import_and_extra_partition(authored, monkeypatch):
    capacity = 2 * 1024**3
    with authored(override=True, snapshot_capacity=capacity, nonzero_tail=True) as case:
        selected_reads = []
        pread = os.pread

        def observed(fd, count, offset):
            if os.fstat(fd).st_size == capacity:
                selected_reads.append((offset, count))
            return pread(fd, count, offset)

        monkeypatch.setattr(os, "pread", observed)
        plan = journey.plan_native_sd(**request(case))
        snapshot = plan["inspection"]["current_image"]
        assert snapshot["image_bytes"] == capacity
        assert "image_sha256" not in snapshot
        assert snapshot["file"]["whole_snapshot_content_hashed"] is False
        result = journey.execute_native_sd(plan)
        assert result["publication"]["accepted"] and result["managed_prior_override_archived"]
        prepared = Path(result["output_image"])
        assert prepared.stat().st_size == case["image"].stat().st_size
        fs, _report, names = media.data_reader(prepared.read_bytes()[OFFSET:], IDENTITY, require_bundled=True)
        assert fs.content(names[b"dcentrald.toml"]["inode"])[1].startswith(b"# TEST saved")
        backup = Path(str(prepared) + media.BACKUP_SUFFIX).read_bytes()
        assert media.decode_gzip(backup, len(case["old_daemon"])) == case["old_daemon"]
        assert selected_reads and all(
            (offset == 0 and count <= 512) or
            (OFFSET <= offset and count <= 1024**2 and offset + count <= OFFSET + media.DATA_BYTES)
            for offset, count in selected_reads)
        # A different MBR could represent additional user partitions. Do not
        # silently discard one while importing the selected native data extent.
        with case["snapshot"].open("r+b") as stream:
            mbr = stream.read(512)
            modified = bytearray(mbr)
            struct.pack_into("<B3sB3sII", modified, 446 + 2 * 16,
                             0, b"\xfe\xff\xff", 0x83, b"\xfe\xff\xff", 135168, 2048)
            stream.seek(0)
            stream.write(modified)
            stream.flush()
        try:
            with pytest.raises(ValueError, match="extra partitions cannot be silently discarded"):
                journey.plan_native_sd(**{**request(case), "output": case["output"].parent / "extra-partition"})
            assert not (case["output"].parent / "extra-partition").exists()
        finally:
            with case["snapshot"].open("r+b") as stream:
                stream.write(mbr)


@pytest.mark.parametrize("cause", ("truncated", "tail", "second", "oversize", "wrong-size"))
def test_strict_single_member_gzip_boundaries(cause):
    raw = media.compress(b"TEST")
    bad = {"truncated": raw[:-1], "tail": raw + b"\0", "second": raw + raw,
           "oversize": raw, "wrong-size": raw}[cause]
    with pytest.raises(ValueError):
        media.decode_gzip(bad, 3 if cause == "oversize" else 5 if cause == "wrong-size" else 4)


def test_dangling_unrecorded_prior_backup_namespace_rejected(tmp_path, monkeypatch):
    """Real namespace boundary; already-qualified firmware/FS upstreams stubbed."""
    image = tmp_path / "namespace.img"
    raw, source = b"TEST user data", b"TEST upstream verified firmware"
    image.write_bytes(raw)
    document = {"schema": media.SCHEMA, "board_target": TARGET, "image": image.name,
                "image_size_bytes": len(raw), "image_sha256": media.pin(raw)["sha256"],
                "version": "0.10.0", "channel": "beta", "operator_data_publisher_authenticated": False,
                "selected_daemon": "bundled", "source": {},
                "data": {"offset": 0, **media.pin(raw), "uuid": IDENTITY}, "prior_override": None}
    for suffix, _maximum in media.SUFFIXES:
        if suffix:
            Path(str(image) + suffix).write_bytes(
                media.encoded(document) if suffix == ".manifest.json" else
                b"{}" if suffix == media.SOURCE_SUFFIX else b"TEST opaque upstream input")
    backup = Path(str(image) + media.BACKUP_SUFFIX)
    try:
        backup.symlink_to(tmp_path / "absent-backup-target")
    except (OSError, NotImplementedError):
        pytest.skip("ordinary dangling symlinks unavailable on this test host")
    assert os.path.lexists(backup) and not backup.exists()
    monkeypatch.setattr(media, "_original_source", lambda *_: source)
    monkeypatch.setattr(media, "data_bounds", lambda *_: 0)
    monkeypatch.setattr(media, "data_reader", lambda *_args, **_kw: (None, {"TEST": "FS upstream stub"}, {}))
    monkeypatch.setattr(media.current_native_release, "validate_current_native_release", lambda *_args, **_kw: {
        "schema": media.current_native_release.SCHEMA, "data_uuid": IDENTITY, "hardware_recipe": "board-default",
        "runtime": {}, "runtime_manifest": {}, "image_sha256": media.pin(source)["sha256"]})
    with pytest.raises(ValueError, match="unrecorded managed prior-daemon backup"):
        media.validate_current_sd_update(image, TARGET, version="0.10.0", channel="beta",
                                         pubkey=tmp_path / "unused-upstream-test-public.pem")


@pytest.mark.skipif(os.name != "posix", reason="Linux owned-process-group preparation backend")
def test_native_formatter_child_inherits_owning_process_group(tmp_path, monkeypatch):
    """Actual native child/FD/wait, with no image or formatter substitution claims."""
    executable = Path(sys.executable)
    if not executable.is_file():
        pytest.skip("native isolated Python process provider unavailable")
    data = tmp_path / "one-byte.data"
    data.write_bytes(b"X")
    monkeypatch.setattr(update.shutil, "which", lambda name: str(executable))
    program = "import os,json; print(json.dumps({'pid':os.getpid(),'pgid':os.getpgrp(),'ppid':os.getppid()}))"
    result = update._run_tool("debugfs", data, ["-I", "-S", "-c", program], tmp_path)
    actual = json.loads((tmp_path / "debugfs.log").read_bytes())
    assert actual["pid"] != os.getpid() and actual["ppid"] == os.getpid()
    assert actual["pgid"] == os.getpgrp()
    assert result["returncode"] == 0 and result["direct_child_reaped"]
    assert data.read_bytes() == b"X"
