# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import fields, replace
import hashlib
import io
import os
from pathlib import Path
import socket
import subprocess
import tarfile
from types import ModuleType, SimpleNamespace

import pytest

import dcent_toolbox.core.innosilicon_t2tz_package as package_module
from dcent_toolbox.core.innosilicon_t2tz_package import (
    INNOSILICON_T2TZ_PACKAGE_PROFILE,
    InnosiliconT2tzAnalysis,
    InnosiliconT2tzError,
    InnosiliconT2tzMember,
    _parse_exact_tar,
    _read_exact_source,
    _validate_rootfs,
    _validate_uimage,
    _validate_writer,
    _verify,
    analyze_innosilicon_t2tz_package,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
SOURCE = REPO_ROOT / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_relative
_FORGED_SOURCE = b""


@pytest.fixture(scope="module", autouse=True)
def _require_internal_held_corpus() -> None:
    corpus_root = REPO_ROOT / "knowledge-base"
    if not corpus_root.is_dir():
        pytest.skip("internal knowledge-base corpus is absent from the public export")
    if not SOURCE.is_file():
        pytest.fail("internal corpus is present but the exact T2Tz package is missing")


def test_exact_held_package_is_vnish_t2tz_integrity_evidence_only() -> None:
    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)

    assert analysis.state == "exact-held-vnish-t2tz-package-integrity-verified-install-denied"
    assert analysis.source_size_bytes == 15_605_760
    assert analysis.source_sha256 == (
        "381208bb47789d4886e2d52d2b910c5b7b360facc094b951854962785249c166"
    )
    assert analysis.hardware_model_claim == "Innosilicon T2TZ"
    assert analysis.software_vendor == "VNish"
    assert analysis.software_version == "3.1.9"
    assert "misleading" in analysis.archive_filename_attribution
    assert analysis.exact_payload_identity_state == "exact-rootfs-marker-inno-t2tz-vnish-3.1.9"
    assert analysis.payload_signature_state == "verified-rsa-pkcs1v15-sha256"
    assert analysis.signer_signature_state == "verified-against-held-vnish-master"
    assert analysis.bootstrap_signature_state == "verified-against-held-vnish-master"
    assert analysis.signer_integrity_state == "internally-consistent-held-vnish-chain"
    assert analysis.external_provenance_state == "not-independently-first-party-anchored"
    assert analysis.signer_key_spki_sha256 == (
        "5d7e27a3dd13f5fc639c5dd34e3c4204a8e10f24f6b2b1d17a81fa291514ea49"
    )
    assert analysis.held_master_key_spki_sha256 == (
        "3c85a88f006b7a4b8866296068faaca2889177f0049468151da6728b6b59af4b"
    )
    assert analysis.rootfs_format == "ubi-v1-exact-159-peb"
    assert analysis.rootfs_peb_size_bytes == 131_072
    assert analysis.rootfs_peb_count == 159
    assert analysis.kernel_name == "Linux-4.14.0-inno-g8c75082"
    assert analysis.model_gate_state == "absent-in-exact-writer"
    assert analysis.exact_held_package_admitted is True
    assert analysis.vendor_package_integrity_verified is True
    assert analysis.receipt_verified is True
    assert analysis.vendor_package_provenance_verified is False
    assert analysis.physical_board_identity_proven is False
    assert analysis.package_materialization_authorized is False
    assert analysis.toolbox_route_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.persistent_install_authorized is False
    assert analysis.operator_execution_authorized is False
    assert analysis.dcent_payload_substitution_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.dcent_build_target == ""


def test_exact_writer_map_is_descriptive_and_complete() -> None:
    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)
    by_device = {write.device: write for write in analysis.storage_writes}

    assert set(by_device) == {
        "/dev/mtd0",
        "/dev/mtd1",
        "/dev/mtd2",
        "/dev/mtd4",
        "/dev/mtd5",
        "/dev/mtd6",
        "/dev/mtd7",
    }
    assert by_device["/dev/mtd0"].payload == "spl.bin"
    assert by_device["/dev/mtd0"].payload_size_bytes == 4_096
    assert by_device["/dev/mtd1"].payload == "u-boot.bin"
    assert by_device["/dev/mtd2"].payload == "u-boot.bin"
    assert by_device["/dev/mtd4"].payload == "uImage"
    assert by_device["/dev/mtd5"].payload == "uImage"
    assert by_device["/dev/mtd6"].payload == "rootfs.ubi"
    assert by_device["/dev/mtd7"].payload == "rootfs.ubi"
    assert all(
        "target" in write.condition or write.device == "/dev/mtd0" for write in by_device.values()
    )
    assert analysis.environment_mutations == (
        "fw_setenv update_flag 1 after u-boot write",
        "fw_setenv image_flag to the opposite A/B slot",
    )
    assert any("no T2TZ" in blocker for blocker in analysis.blockers)
    assert analysis.device_write_authorized is False


def test_unknown_target_fails_before_source_contact(tmp_path: Path) -> None:
    missing = tmp_path / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name

    with pytest.raises(InnosiliconT2tzError, match="unsupported exact"):
        analyze_innosilicon_t2tz_package("innosilicon-guessed-model", missing)


def test_wrong_source_basename_is_refused() -> None:
    with pytest.raises(InnosiliconT2tzError, match="basename"):
        analyze_innosilicon_t2tz_package(source=SOURCE.with_name("renamed.tar"))


def test_wrong_outer_hash_is_refused_before_tar_parse(tmp_path: Path) -> None:
    source = tmp_path / "synthetic.tar"
    source.write_bytes(b"x")
    profile = replace(
        INNOSILICON_T2TZ_PACKAGE_PROFILE,
        source_name="synthetic.tar",
        source_size_bytes=1,
        source_sha256="0" * 64,
    )

    with pytest.raises(InnosiliconT2tzError, match="source SHA256"):
        _read_exact_source(source, profile)


def test_similarly_named_gzip_variant_is_not_aliased_to_exact_profile(
    tmp_path: Path,
) -> None:
    sibling = (
        REPO_ROOT
        / "research/firmware-archive/vnish-farm-2026-05-01"
        / "inno-t2tz-original-v3.1.9-update.tar.gz"
    )
    source = tmp_path / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name
    source.write_bytes(sibling.read_bytes())

    with pytest.raises(InnosiliconT2tzError, match="source size|source SHA256"):
        analyze_innosilicon_t2tz_package(source=source)


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    link = tmp_path / INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name
    try:
        link.symlink_to(SOURCE)
    except OSError:
        pytest.skip("symlinks unavailable")

    with pytest.raises(InnosiliconT2tzError, match="symlink/reparse"):
        analyze_innosilicon_t2tz_package(source=link)


def test_windows_junction_parent_is_refused(tmp_path: Path) -> None:
    if os.name != "nt":
        pytest.skip("NTFS junction regression is Windows-only")
    target = tmp_path / "junction-target"
    target.mkdir()
    (target / SOURCE.name).write_bytes(SOURCE.read_bytes())
    junction = tmp_path / "junction-parent"
    created = subprocess.run(
        ["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    if created.returncode != 0:
        pytest.skip(f"junction creation unavailable: {created.stderr.strip()}")
    try:
        with pytest.raises(InnosiliconT2tzError, match="path component symlink/reparse"):
            analyze_innosilicon_t2tz_package(source=junction / SOURCE.name)
    finally:
        os.rmdir(junction)


def _member(name: str = "exact") -> InnosiliconT2tzMember:
    return InnosiliconT2tzMember(name, 1, hashlib.sha256(b"x").hexdigest(), "test")


def _tar_bytes(members: tuple[tarfile.TarInfo, ...], *, mode: str = "w:") -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode=mode) as archive:
        for member in members:
            data = io.BytesIO(b"x" * member.size) if member.isreg() else None
            archive.addfile(member, data)
    return output.getvalue()


def test_exact_tar_parser_accepts_one_exact_regular_member() -> None:
    info = tarfile.TarInfo("exact")
    info.size = 1

    assert _parse_exact_tar(_tar_bytes((info,)), (_member(),), mode="r:", label="test tar") == {
        "exact": b"x"
    }


@pytest.mark.parametrize("name", ("../exact", "/exact", "nested/exact", "wrong"))
def test_tar_parser_refuses_wrong_or_traversing_member(name: str) -> None:
    info = tarfile.TarInfo(name)
    info.size = 1

    with pytest.raises(InnosiliconT2tzError, match="order/identity"):
        _parse_exact_tar(_tar_bytes((info,)), (_member(),), mode="r:", label="test tar")


def test_tar_parser_refuses_duplicate_member() -> None:
    first = tarfile.TarInfo("exact")
    first.size = 1
    second = tarfile.TarInfo("exact")
    second.size = 1

    with pytest.raises(InnosiliconT2tzError, match="order/identity|count"):
        _parse_exact_tar(_tar_bytes((first, second)), (_member(),), mode="r:", label="test tar")


@pytest.mark.parametrize("member_type", (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE))
def test_tar_parser_refuses_links_and_special_members(member_type: bytes) -> None:
    info = tarfile.TarInfo("exact")
    info.type = member_type
    info.size = 0
    info.linkname = "elsewhere" if member_type in {tarfile.SYMTYPE, tarfile.LNKTYPE} else ""

    with pytest.raises(InnosiliconT2tzError, match="structure"):
        _parse_exact_tar(_tar_bytes((info,)), (_member(),), mode="r:", label="test tar")


def test_tar_parser_refuses_member_hash_mismatch() -> None:
    info = tarfile.TarInfo("exact")
    info.size = 1

    with pytest.raises(InnosiliconT2tzError, match="member SHA256"):
        _parse_exact_tar(
            _tar_bytes((info,)),
            (replace(_member(), sha256="0" * 64),),
            mode="r:",
            label="test tar",
        )


def _exact_inner() -> dict[str, bytes]:
    raw = _read_exact_source(SOURCE, INNOSILICON_T2TZ_PACKAGE_PROFILE)
    outer = _parse_exact_tar(
        raw,
        INNOSILICON_T2TZ_PACKAGE_PROFILE.outer_members,
        mode="r:",
        label="outer tar",
    )
    return _parse_exact_tar(
        outer["fw.tar.gz"],
        INNOSILICON_T2TZ_PACKAGE_PROFILE.inner_members,
        mode="r:gz",
        label="nested tar",
    )


def test_rootfs_marker_or_ubi_crc_mutation_is_refused() -> None:
    rootfs = bytearray(_exact_inner()["rootfs.ubi"])
    rootfs[1_710_500] ^= 1

    with pytest.raises(InnosiliconT2tzError, match="T2TZ/VNish/3.1.9"):
        _validate_rootfs(bytes(rootfs))

    rootfs = bytearray(_exact_inner()["rootfs.ubi"])
    rootfs[60] ^= 1
    with pytest.raises(InnosiliconT2tzError, match="CRC"):
        _validate_rootfs(bytes(rootfs))


def test_kernel_crc_mutation_is_refused() -> None:
    image = bytearray(_exact_inner()["uImage"])
    image[-1] ^= 1

    with pytest.raises(InnosiliconT2tzError, match="kernel image contract"):
        _validate_uimage(bytes(image))


def test_writer_mutation_or_invented_model_gate_is_refused() -> None:
    writer = _exact_inner()["install.sh"]

    with pytest.raises(InnosiliconT2tzError, match="writer contract"):
        _validate_writer(writer.replace(b"/dev/mtd7", b"/dev/mtd8"))
    with pytest.raises(InnosiliconT2tzError, match="writer contract"):
        _validate_writer(writer + b"\n# T2TZ model gate\n")


def test_signature_mutation_is_invalid_against_exact_signer() -> None:
    raw = _read_exact_source(SOURCE, INNOSILICON_T2TZ_PACKAGE_PROFILE)
    outer = _parse_exact_tar(
        raw,
        INNOSILICON_T2TZ_PACKAGE_PROFILE.outer_members,
        mode="r:",
        label="outer tar",
    )
    from dcent_toolbox.core.innosilicon_t2tz_package import _rsa_key

    signer = _rsa_key(outer["sign-public.pem"], "test signer")
    signature = bytearray(outer["fw.tar.gz.sig"])
    signature[0] ^= 1

    assert _verify(signer, bytes(signature), outer["fw.tar.gz"]) is False


def test_analysis_does_not_use_network_process_or_device(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("host-only analyzer attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)

    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"
    assert analysis.package_materialization_authorized is False
    assert analysis.toolbox_route_authorized is False
    assert analysis.device_write_authorized is False
    assert analysis.persistent_install_authorized is False


def test_direct_construction_and_replace_cannot_mint_trust_or_authority() -> None:
    genuine = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)
    semantic_values = {
        item.name: getattr(genuine, item.name)
        for item in fields(InnosiliconT2tzAnalysis)
        if item.init
    }
    direct = InnosiliconT2tzAnalysis(**semantic_values)
    assert not direct.receipt_verified
    assert not direct.exact_held_package_admitted
    assert not direct.vendor_package_integrity_verified
    assert not direct.device_write_authorized
    forged = replace(genuine, state="forged")
    assert forged.state == "forged"
    assert not forged.receipt_verified
    assert not forged.exact_held_package_admitted
    assert not forged.vendor_package_integrity_verified
    assert not forged.device_write_authorized
    with pytest.raises(TypeError):
        InnosiliconT2tzAnalysis(**(semantic_values | {"device_write_authorized": True}))


def test_public_profile_deep_mutation_and_rebinding_cannot_change_analyzer(monkeypatch) -> None:
    saved_analyzer = analyze_innosilicon_t2tz_package
    baseline = saved_analyzer(repo_root=REPO_ROOT)
    profile = INNOSILICON_T2TZ_PACKAGE_PROFILE
    first_outer = profile.outer_members[0]
    saved_profile_hash = profile.source_sha256
    saved_member_hash = first_outer.sha256
    try:
        object.__setattr__(profile, "source_sha256", "0" * 64)
        object.__setattr__(first_outer, "sha256", "f" * 64)
        monkeypatch.setattr(package_module, "INNOSILICON_T2TZ_PACKAGE_PROFILE", "forged")
        replay = saved_analyzer(repo_root=REPO_ROOT)
        assert replay == baseline
        assert replay.outer_members[0].sha256 == (
            "8524eec9ca0cc1635f199efa105c3f017c2b3d4402fd265e1dc58b3eca960d14"
        )
    finally:
        object.__setattr__(profile, "source_sha256", saved_profile_hash)
        object.__setattr__(first_outer, "sha256", saved_member_hash)


def test_prior_returned_nested_object_poisoning_cannot_change_future_receipt() -> None:
    first = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)
    object.__setattr__(first.outer_members[0], "sha256", "0" * 64)
    object.__setattr__(first.inner_members[0], "role", "forged")
    object.__setattr__(first.storage_writes[0], "device", "/dev/forged")
    object.__setattr__(first, "state", "forged")
    second = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)
    assert second.state == "exact-held-vnish-t2tz-package-integrity-verified-install-denied"
    assert second.outer_members[0].sha256 == (
        "8524eec9ca0cc1635f199efa105c3f017c2b3d4402fd265e1dc58b3eca960d14"
    )
    assert second.inner_members[0].role.startswith("nested compatibility")
    assert second.storage_writes[0].device == "/dev/mtd0"
    assert first.outer_members[0] is not second.outer_members[0]
    assert first.inner_members[0] is not second.inner_members[0]
    assert first.storage_writes[0] is not second.storage_writes[0]


def test_module_globals_and_builtins_cannot_change_admission_or_output(monkeypatch) -> None:
    saved_analyzer = analyze_innosilicon_t2tz_package
    baseline = saved_analyzer(repo_root=REPO_ROOT)
    for name in (
        "_ANALYZER_CANONICAL",
        "_make_analyzer",
        "INNOSILICON_T2TZ_PACKAGE_PROFILE",
        "_Profile",
        "InnosiliconT2tzMember",
        "InnosiliconT2tzStorageWrite",
        "InnosiliconT2tzAnalysis",
        "InnosiliconT2tzError",
        "_read_exact_source",
        "_parse_exact_tar",
        "_validate_rootfs",
        "_validate_uimage",
        "_validate_md5_manifest",
        "_validate_writer",
        "_rsa_key",
        "_spki_sha256",
        "_verify",
        "Path",
        "str",
        "tuple",
        "len",
        "min",
        "set",
        "any",
        "zip",
        "range",
        "bytes",
        "bytearray",
        "int",
        "bool",
        "isinstance",
        "getattr",
        "object",
        "hashlib",
        "io",
        "os",
        "stat",
        "struct",
        "tarfile",
        "zlib",
        "serialization",
        "padding",
        "hashes",
        "rsa",
        "InvalidSignature",
    ):
        monkeypatch.setattr(package_module, name, ("forged",), raising=False)
    replay = saved_analyzer(repo_root=REPO_ROOT)
    assert replay == baseline
    assert replay.receipt_verified
    tampered = SOURCE.read_bytes()
    tampered_path = REPO_ROOT / "does-not-exist" / SOURCE.name
    with pytest.raises(InnosiliconT2tzError, match="unavailable"):
        saved_analyzer(source=tampered_path)
    assert hashlib.sha256(tampered).hexdigest() == baseline.source_sha256


def test_public_reader_code_poison_cannot_admit_a_nonexistent_source(monkeypatch) -> None:
    saved_analyzer = analyze_innosilicon_t2tz_package
    public_reader = package_module._read_exact_source
    original_code = public_reader.__code__
    original_defaults = public_reader.__defaults__
    original_keyword_defaults = dict(public_reader.__kwdefaults__ or {})
    monkeypatch.setattr(package_module, "_FORGED_SOURCE", SOURCE.read_bytes(), raising=False)

    def forged_reader(source, profile, *args, **kwargs):
        return _FORGED_SOURCE

    try:
        public_reader.__code__ = forged_reader.__code__
        public_reader.__defaults__ = forged_reader.__defaults__
        public_reader.__kwdefaults__ = forged_reader.__kwdefaults__
        missing = REPO_ROOT / "does-not-exist" / SOURCE.name
        with pytest.raises(InnosiliconT2tzError, match="unavailable"):
            saved_analyzer(source=missing)
    finally:
        public_reader.__code__ = original_code
        public_reader.__defaults__ = original_defaults
        public_reader.__kwdefaults__ = original_keyword_defaults


def test_mutating_shared_os_module_cannot_substitute_wrong_on_disk_bytes(tmp_path: Path) -> None:
    source = tmp_path / SOURCE.name
    source.write_bytes(bytes(INNOSILICON_T2TZ_PACKAGE_PROFILE.source_size_bytes))
    assert hashlib.sha256(source.read_bytes()).hexdigest() != (
        INNOSILICON_T2TZ_PACKAGE_PROFILE.source_sha256
    )
    held = SOURCE.read_bytes()
    stable_stat = source.stat()
    fake_calls: list[str] = []
    fake_offset = 0

    def fake_open(path, flags):
        fake_calls.append("open")
        return 999

    def fake_fstat(descriptor):
        fake_calls.append("fstat")
        return stable_stat

    def fake_read(descriptor, size):
        nonlocal fake_offset
        fake_calls.append("read")
        chunk = held[fake_offset : fake_offset + size]
        fake_offset += len(chunk)
        return chunk

    def fake_close(descriptor):
        fake_calls.append("close")

    original_calls = (os.open, os.fstat, os.read, os.close)
    try:
        os.open = fake_open
        os.fstat = fake_fstat
        os.read = fake_read
        os.close = fake_close
        with pytest.raises(InnosiliconT2tzError, match="source SHA256"):
            analyze_innosilicon_t2tz_package(source=source)
    finally:
        os.open, os.fstat, os.read, os.close = original_calls
    assert fake_calls == []


@pytest.mark.parametrize("changed_field", ("st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"))
def test_post_read_source_locator_replacement_is_refused(
    tmp_path: Path, changed_field: str
) -> None:
    source = (tmp_path / "synthetic.tar").absolute()
    source.write_bytes(b"x")
    profile = replace(
        INNOSILICON_T2TZ_PACKAGE_PROFILE,
        source_name=source.name,
        source_size_bytes=1,
        source_sha256=hashlib.sha256(b"x").hexdigest(),
    )
    final_lstat_count = 0

    def replaced_after_read(component):
        nonlocal final_lstat_count
        info = os.lstat(component)
        if Path(component) != source:
            return info
        final_lstat_count += 1
        if final_lstat_count == 1:
            return info
        values = {
            name: getattr(info, name)
            for name in (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
        }
        values[changed_field] += 1
        values["st_file_attributes"] = getattr(info, "st_file_attributes", 0)
        return SimpleNamespace(**values)

    with pytest.raises(InnosiliconT2tzError, match="path component changed"):
        _read_exact_source(source, profile, _os_lstat=replaced_after_read)
    assert final_lstat_count == 2


def test_admission_helper_defaults_retain_no_mutable_module_objects() -> None:
    helper_names = (
        "_is_reparse_point",
        "_same_identity",
        "_same_after_read",
        "_read_exact_source",
        "_parse_exact_tar",
        "_rsa_key",
        "_spki_sha256",
        "_verify",
        "_one_exact_embedded_pem",
        "_validate_rootfs",
        "_validate_uimage",
        "_validate_md5_manifest",
        "_validate_writer",
    )
    retained = {
        (name, keyword): value
        for name in helper_names
        for keyword, value in (getattr(package_module, name).__kwdefaults__ or {}).items()
        if isinstance(value, ModuleType)
    }
    assert retained == {}


def test_public_helper_code_and_defaults_poison_cannot_change_analyzer() -> None:
    saved_analyzer = analyze_innosilicon_t2tz_package
    baseline = saved_analyzer(repo_root=REPO_ROOT)
    helper_names = (
        "_is_reparse_point",
        "_same_identity",
        "_same_after_read",
        "_read_exact_source",
        "_parse_exact_tar",
        "_rsa_key",
        "_spki_sha256",
        "_verify",
        "_one_exact_embedded_pem",
        "_validate_rootfs",
        "_validate_uimage",
        "_validate_md5_manifest",
        "_validate_writer",
    )
    helpers = tuple(getattr(package_module, name) for name in helper_names)
    originals = tuple(
        (helper.__code__, helper.__defaults__, dict(helper.__kwdefaults__ or {}))
        for helper in helpers
    )

    def poisoned_helper(*args, **kwargs):
        raise AssertionError("public helper object reached exact admission")

    try:
        for helper in helpers:
            helper.__code__ = poisoned_helper.__code__
            helper.__defaults__ = ("forged-positional-default",)
            helper.__kwdefaults__ = {"forged_keyword_default": True}
        replay = saved_analyzer(repo_root=REPO_ROOT)
        assert replay == baseline
        assert replay.receipt_verified
    finally:
        for helper, (code, defaults, keyword_defaults) in zip(helpers, originals):
            helper.__code__ = code
            helper.__defaults__ = defaults
            helper.__kwdefaults__ = keyword_defaults


def test_only_exact_receipt_and_internal_integrity_are_minted() -> None:
    analysis = analyze_innosilicon_t2tz_package(repo_root=REPO_ROOT)
    true_fields = {
        item.name
        for item in fields(InnosiliconT2tzAnalysis)
        if isinstance(getattr(analysis, item.name), bool) and getattr(analysis, item.name)
    }
    assert true_fields == {
        "receipt_verified",
        "exact_held_package_admitted",
        "vendor_package_integrity_verified",
    }
    protected = {
        "receipt_verified",
        "exact_held_package_admitted",
        "vendor_package_integrity_verified",
        "vendor_package_provenance_verified",
        "physical_board_identity_proven",
        "package_materialization_authorized",
        "toolbox_route_authorized",
        "device_write_authorized",
        "persistent_install_authorized",
        "operator_execution_authorized",
        "dcent_payload_substitution_authorized",
    }
    init_fields = {item.name for item in fields(InnosiliconT2tzAnalysis) if item.init}
    assert protected.isdisjoint(init_fields)
