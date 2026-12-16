# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import socket
import struct
import subprocess
import tarfile
import zipfile

import pytest

from dcent_toolbox.core import am3_bb_install_evidence as subject
from dcent_toolbox.core.am3_bb_install_evidence import (
    Am3BbEvidenceError,
    analyze_am3_bb_install_evidence,
    materialize_am3_bb_vendor_sd_image,
    write_am3_bb_install_evidence_report,
)


WORKSPACE = Path(__file__).resolve().parents[3]


def _sha(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _image(
    partitions: tuple[tuple[int, int, int, int], ...],
    *,
    size: int = 1024,
) -> bytes:
    sector = bytearray(512)
    for index, (boot, kind, start, sectors) in enumerate(partitions):
        offset = 446 + index * 16
        sector[offset] = boot
        sector[offset + 4] = kind
        struct.pack_into("<II", sector, offset + 8, start, sectors)
    sector[510:512] = b"\x55\xaa"
    return bytes(sector) + b"I" * (size - 512)


def _fixture_profile(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    target: str = "am3-bb-fixture",
    stock: bool = True,
    extra_tar_member: bool = False,
) -> tuple[subject._Profile, bytes]:
    corpus = root / "research/firmware-archive/vnish-farm-2026-05-01"
    vnish_rel = "antminer/fixture/vendor-sd.tar.gz"
    vnish_path = corpus / vnish_rel
    vnish_path.parent.mkdir(parents=True)
    partitions = (
        (0x80, 0x0C, 1, 1),
        (0x00, 0x00, 0, 0),
        (0x00, 0x00, 0, 0),
        (0x00, 0x00, 0, 0),
    )
    image = _image(partitions)
    with tarfile.open(vnish_path, "w:gz") as archive:
        member = tarfile.TarInfo("exact-vendor.img")
        member.size = len(image)
        archive.addfile(member, io.BytesIO(image))
        if extra_tar_member:
            extra = tarfile.TarInfo("unexpected")
            extra.size = 1
            archive.addfile(extra, io.BytesIO(b"x"))
    archive_bytes = vnish_path.read_bytes()

    stock_rel: str | None = None
    stock_size: int | None = None
    stock_sha: str | None = None
    update_bmu_sha: str | None = None
    component_hashes: tuple[tuple[str, str], ...] = ()
    if stock:
        stock_rel = "stock/fixture/recovery.zip"
        stock_path = corpus / stock_rel
        stock_path.parent.mkdir(parents=True)
        components = {
            "bin/update.bmu": b"target-bound-bmu",
            "devicetree.dtb": b"dtb",
            "uEnv.txt": b"uenv",
            "uImage": b"kernel",
            "update.image.gz": b"ramdisk",
        }
        with zipfile.ZipFile(stock_path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in subject._STOCK_NAMES:
                if name.endswith("/"):
                    archive.writestr(name, b"")
                else:
                    archive.writestr(name, components.get(name, f"sig:{name}".encode()))
        stock_bytes = stock_path.read_bytes()
        stock_size = len(stock_bytes)
        stock_sha = _sha(stock_bytes)
        update_bmu_sha = _sha(components["bin/update.bmu"])
        component_hashes = tuple(
            (name, _sha(components[name]))
            for name in ("uEnv.txt", "uImage", "devicetree.dtb", "update.image.gz")
        )

    profile = subject._Profile(
        target=target,
        vendor_model="Fixture exact BeagleBone",
        vnish_archive=vnish_rel,
        vnish_archive_size=len(archive_bytes),
        vnish_archive_sha256=_sha(archive_bytes),
        vnish_image_member="exact-vendor.img",
        vnish_image_size=len(image),
        vnish_image_sha256=_sha(image),
        vnish_boot_bin_sha256=_sha(b"boot-model-bound"),
        vnish_kernel_sha256=_sha(b"shared-kernel"),
        vnish_dtb_sha256=_sha(b"shared-dtb"),
        vnish_update_sha256=_sha(b"model-update"),
        partitions=partitions,
        stock_archive=stock_rel,
        stock_archive_size=stock_size,
        stock_archive_sha256=stock_sha,
        stock_update_bmu_sha256=update_bmu_sha,
        stock_component_hashes=component_hashes,
    )
    monkeypatch.setitem(subject._PROFILES, target, profile)
    return profile, image


def test_exact_archives_produce_evidence_not_install_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch)

    result = analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)

    assert result.state == "exact-vendor-sd-and-stock-recovery-evidence-verified"
    assert result.vnish_sd_image_sha256 == profile.vnish_image_sha256
    assert result.sd_partition_geometry[0] == {
        "index": 1,
        "boot_flag": 0x80,
        "type": 0x0C,
        "start_lba": 1,
        "sectors": 1,
    }
    assert result.model_specific_boot_artifact is True
    assert result.vendor_sd_host_file_materialization_authorized is True
    assert result.dcent_external_media_write_authorized_by_this_evidence is False
    assert result.persistent_install_authorized is False
    assert result.raw_nand_write_authorized is False
    assert "12-part-auto-erase-write" in result.stock_recovery_layout
    assert len(result.vnish_dtb_nand_geometry) == 12
    assert result.vnish_dtb_nand_geometry[7]["size"] == 0x580000
    assert result.stock_recovery_dtb_nand_geometry[7]["size"] == 0x500000
    assert result.stock_layout_sources_conflict is True
    assert "-(usrdata)" in (result.stock_embedded_uboot_mtdparts or "")
    assert any("no backup" in item.lower() for item in result.stock_recovery_behavior)
    rendered = json.dumps(result.to_dict()).lower()
    assert '"device_contact": "none"' in rendered
    assert '"network_contact": "none"' in rendered
    assert '"state": "installed"' not in rendered


def test_production_profiles_keep_model_specific_boot_pins() -> None:
    profiles = [subject._PROFILES[target] for target in subject.AM3_BB_EVIDENCE_TARGETS]
    assert len({profile.vnish_boot_bin_sha256 for profile in profiles}) == len(profiles) == 6
    assert len({profile.vnish_kernel_sha256 for profile in profiles}) == 1
    assert len({profile.vnish_dtb_sha256 for profile in profiles}) == 1
    assert subject._PROFILES["am3-bb-s19-88"].stock_archive is None


def _corpus_workspace() -> Path:
    corpus = WORKSPACE / "research/firmware-archive/vnish-farm-2026-05-01"
    if corpus.is_dir():
        return WORKSPACE
    try:
        common = subprocess.run(
            ["git", "-C", str(WORKSPACE), "rev-parse", "--git-common-dir"],
            capture_output=True, text=True, timeout=15, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return WORKSPACE
    common_path = Path(common)
    if not common_path.is_absolute():
        common_path = WORKSPACE / common_path
    main_root = common_path.resolve().parent
    if (main_root / "research/firmware-archive/vnish-farm-2026-05-01").is_dir():
        return main_root
    return WORKSPACE


def test_s19j_plus_profile_binds_both_exact_vendor_host_sources() -> None:
    target = "am3-bb-s19j-plus"
    profile = subject._PROFILES[target]
    corpus_root = _corpus_workspace()
    source = (
        corpus_root / "research/firmware-archive/vnish-farm-2026-05-01" / profile.vnish_archive
    )
    if not source.is_file():
        pytest.skip("private held S19j+ BeagleBone archive is not present")

    result = analyze_am3_bb_install_evidence(corpus_root, board_target=target)

    assert result.vendor_model == "Antminer S19j+ BeagleBone"
    assert result.state == "exact-vendor-sd-and-stock-recovery-evidence-verified"
    assert result.vnish_sd_archive.size == 17_104_848
    assert result.vnish_sd_archive.sha256 == (
        "d6200a2c0b375766bed22107c16eae5bfc96c48ecd7afb545d6c2d5d7df594e3"
    )
    assert result.vnish_sd_image_size == 52_429_312
    assert result.vnish_sd_image_sha256 == (
        "1cefde513d7a84fede9518606de0b7054c7838e398cdd586ad8200e6c4306277"
    )
    assert result.vnish_boot_bin_sha256 == (
        "b33065a6718c3063c030abbc4ef527ee463b1c02fcbf749119aebbf8654ffc0b"
    )
    assert result.vnish_update_sha256 == (
        "a3526207b17fd0e3dfc3c114867bb3dc22f422fa5130c4ec9c7b86557a7ca34a"
    )
    assert result.stock_recovery_archive is not None
    assert result.stock_recovery_archive.size == 19_615_883
    assert result.stock_recovery_archive.sha256 == (
        "98b0d1b9d17b3042981b5032064db2d89bce2781fb7762489145fb405329d403"
    )
    assert result.stock_recovery_dtb_nand_geometry[7]["size"] == 0x500000
    assert result.vnish_dtb_nand_geometry[7]["size"] == 0x580000
    assert result.stock_layout_sources_conflict
    assert result.stock_embedded_uboot_mtdparts is not None
    assert result.stock_embedded_uboot_mtdparts.endswith(", -(usrdata)")
    assert "The exact stock recovery archive covers BBCtrl_BHB42701 only." in result.blockers
    assert (
        "The stock recovery DTB and VNish DTB both expose twelve partitions, "
        "but their kernel bounds differ (0x500000 versus 0x580000)."
    ) in result.blockers
    assert not any("no stock-to-VNish" in blocker for blocker in result.blockers)
    assert result.dcent_payload_state == "missing-exact-target-payload-and-hardware-contract"
    assert result.vendor_sd_host_file_materialization_authorized is True
    assert result.dcent_external_media_write_authorized_by_this_evidence is False
    assert result.persistent_install_authorized is False
    assert result.raw_nand_write_authorized is False
    assert result.device_contact == "none"
    assert result.network_contact == "none"
    assert result.helper_execution == "none"
    listed = {row["board_target"]: row for row in subject.list_am3_bb_install_evidence_profiles()}[
        target
    ]
    assert listed["route_kind"] == "vendor-host-artifact"
    assert listed["dcent_route_kind"] == "none"
    assert listed["block_device_write_authorized"] is False
    assert listed["persistent_install_authorized"] is False


def test_unregistered_s19j_plus_materializes_only_an_exact_host_file(
    tmp_path: Path,
) -> None:
    target = "am3-bb-s19j-plus"
    profile = subject._PROFILES[target]
    source = (
        WORKSPACE / "research/firmware-archive/vnish-farm-2026-05-01" / profile.vnish_archive
    )
    if not source.is_file():
        pytest.skip("private held S19j+ BeagleBone archive is not present")
    source_before = source.read_bytes()
    output = tmp_path / "s19j-plus-bb-vendor.img"

    saved = materialize_am3_bb_vendor_sd_image(
        WORKSPACE,
        output,
        board_target=target,
        accept_vendor_artifact=True,
    )

    assert saved["artifact_kind"] == "exact-held-vendor-sd-image"
    assert saved["size"] == 52_429_312
    assert saved["sha256"] == profile.vnish_image_sha256
    assert saved["dcent_external_media_write_authorized_by_this_evidence"] is False
    assert saved["persistent_install_authorized"] is False
    assert saved["device_contact"] == "none"
    assert saved["block_device_write"] == "none"
    assert output.stat().st_size == 52_429_312
    assert _sha(output.read_bytes()) == profile.vnish_image_sha256
    assert source.read_bytes() == source_before


@pytest.mark.parametrize(("model", "miner", "image_sha", "nand_sha", "stock_boundary"), [
    (
        "s19jpro-a",
        "Antminer S19j Pro A",
        "6e561d8c2ca967929e36b845de43d4588785ebab5c242c1cd408796250460982",
        "37ddb3be5e224c15df665da2689b3a49fdbb8493001c423060a54706f3b8e768",
        "BBCtrl_BHB42601_A merged BMU",
    ),
    (
        "s19jpro-plus",
        "Antminer S19j Pro+",
        "3d8370bb18edce954a4dc8dd19a8cde3bc4140acf082c3ae4d2809e355899dc8",
        "31bef4130c578cc2b149d3659130fae0f192801000c7aab2b522fb5b73d80833",
        "merged stock BMU has no BBCtrl component",
    ),
])
def test_held_vnish_sibling_preserves_sd_and_reports_independent_nand_metadata(
    tmp_path: Path, model: str, miner: str, image_sha: str, nand_sha: str,
    stock_boundary: str,
) -> None:
    target = f"am3-bb-{model}"
    profile = subject._PROFILES[target]
    assert profile.vnish_nand is not None
    corpus = WORKSPACE / subject._CORPUS_ROOT
    sd_source = corpus / profile.vnish_archive
    nand_source = corpus / profile.vnish_nand.archive
    if not sd_source.is_file() or not nand_source.is_file():
        pytest.skip("private held VNish BBCtrl archives are not present")

    evidence = analyze_am3_bb_install_evidence(WORKSPACE, board_target=target)
    nand = evidence.vnish_nand_install_evidence
    assert nand is not None
    assert evidence.state == "exact-vendor-sd-and-nand-evidence-verified-stock-recovery-missing"
    assert evidence.stock_recovery_archive is None
    assert evidence.stock_recovery_dtb_nand_geometry == ()
    assert evidence.stock_recovery_layout == "not-held-for-exact-target"
    assert any(stock_boundary in blocker for blocker in evidence.blockers)
    assert nand.archive.sha256 == nand_sha
    assert nand.firmware_identity == {
        "fw_name": "Vnish",
        "fw_version": "1.2.6-rc5",
        "install_type": "nand",
        "miner": miner,
        "model": model,
        "platform": "bb",
    }
    assert {part.role: part.sha256 for part in nand.components} == {
        "devicetree.dtb": evidence.vnish_dtb_sha256,
        "uImage": evidence.vnish_kernel_sha256,
        "uramdisk.image.gz": profile.vnish_nand.ramdisk_sha256,
    }
    assert evidence.boot_witness == "not_observed_by_this_analyzer"
    assert evidence.dcent_external_media_write_authorized_by_this_evidence is False
    assert evidence.persistent_install_authorized is False
    assert evidence.raw_nand_write_authorized is False

    output = tmp_path / f"{target}-vendor.img"
    result = materialize_am3_bb_vendor_sd_image(
        WORKSPACE, output, board_target=target, accept_vendor_artifact=True,
    )
    assert result["artifact_kind"] == "exact-held-vendor-sd-image"
    assert result["size"] == output.stat().st_size == 52_429_312
    assert result["sha256"] == _sha(output.read_bytes()) == image_sha
    assert result["block_device_write"] == "none"
    assert _sha(sd_source.read_bytes()) == profile.vnish_archive_sha256
    assert _sha(nand_source.read_bytes()) == nand_sha


@pytest.mark.parametrize(
    ("control", "reason"),
    [
        ("sd", "VNish SD archive SHA256 does not match"),
        ("nand", "VNish NAND archive SHA256 does not match"),
        ("identity", "VNish NAND etc/fw-info does not identify the exact BBCtrl model"),
    ],
)
def test_held_vnish_sibling_cannot_cross_sd_nand_or_model_identity(
    monkeypatch: pytest.MonkeyPatch, control: str, reason: str,
) -> None:
    target = "am3-bb-s19jpro-a"
    profile = subject._PROFILES[target]
    sibling = subject._PROFILES["am3-bb-s19jpro-plus"]
    nand, other = profile.vnish_nand, sibling.vnish_nand
    assert nand is not None and other is not None
    paths = (profile.vnish_archive, sibling.vnish_archive, nand.archive, other.archive)
    if not all((WORKSPACE / subject._CORPUS_ROOT / path).is_file() for path in paths):
        pytest.skip("private held VNish BBCtrl archives are not present")

    if control == "sd":
        crossed = replace(
            profile,
            vnish_archive=sibling.vnish_archive,
            vnish_archive_size=sibling.vnish_archive_size,
        )
    elif control == "nand":
        crossed = replace(profile, vnish_nand=replace(
            nand, archive=other.archive, archive_size=other.archive_size,
        ))
    else:
        # The intact sibling archive passes its own pins but not the selected model.
        crossed = replace(profile, vnish_nand=replace(other, model=nand.model, miner=nand.miner))
    monkeypatch.setitem(subject._PROFILES, target, crossed)

    with pytest.raises(Am3BbEvidenceError, match=reason):
        analyze_am3_bb_install_evidence(WORKSPACE, board_target=target)


def test_wrong_target_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(Am3BbEvidenceError, match="must be one of"):
        analyze_am3_bb_install_evidence(tmp_path, board_target="am3-bb")


def test_tampered_archive_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch)
    path = (
        tmp_path / "research/firmware-archive/vnish-farm-2026-05-01" / profile.vnish_archive
    )
    path.write_bytes(path.read_bytes() + b"tamper")

    with pytest.raises(Am3BbEvidenceError, match="size does not match"):
        analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)


def test_hash_pinned_tar_still_rejects_extra_member(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch, extra_tar_member=True)
    with pytest.raises(Am3BbEvidenceError, match="exactly one member"):
        analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)


def test_source_change_during_inspection_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch, stock=False)
    real_hash_fd = subject._hash_fd
    calls = 0

    def _unstable_hash(descriptor: int) -> str:
        nonlocal calls
        calls += 1
        if calls == 2:
            return "0" * 64
        return real_hash_fd(descriptor)

    monkeypatch.setattr(subject, "_hash_fd", _unstable_hash)
    with pytest.raises(Am3BbEvidenceError, match="changed while inspected"):
        analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)


def test_stock_component_pin_is_independently_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch)
    monkeypatch.setitem(
        subject._PROFILES,
        profile.target,
        replace(
            profile,
            stock_component_hashes=tuple(
                (name, "0" * 64 if name == "uImage" else digest)
                for name, digest in profile.stock_component_hashes
            ),
        ),
    )
    with pytest.raises(Am3BbEvidenceError, match="component SHA256 mismatch: uImage"):
        analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)


def test_analysis_has_no_contact_or_helper_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch)

    def _forbidden(*args, **kwargs):
        raise AssertionError("AM3 evidence inspection attempted external execution/contact")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(subprocess, "run", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)

    result = analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)
    assert result.device_contact == "none"
    assert result.helper_execution == "none"


def test_vendor_image_materialization_is_acknowledged_exclusive_and_host_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile, image = _fixture_profile(tmp_path, monkeypatch)
    output = tmp_path / "materialized-vendor.img"

    with pytest.raises(Am3BbEvidenceError, match="acknowledgement"):
        materialize_am3_bb_vendor_sd_image(tmp_path, output, board_target=profile.target)
    assert not output.exists()

    result = materialize_am3_bb_vendor_sd_image(
        tmp_path,
        output,
        board_target=profile.target,
        accept_vendor_artifact=True,
    )
    assert output.read_bytes() == image
    assert result["artifact_kind"] == "exact-held-vendor-sd-image"
    assert result["block_device_write"] == "none"
    assert result["persistent_install_authorized"] is False
    with pytest.raises(Am3BbEvidenceError, match="must not already exist"):
        materialize_am3_bb_vendor_sd_image(
            tmp_path,
            output,
            board_target=profile.target,
            accept_vendor_artifact=True,
        )


def test_report_is_exclusive_and_preserves_authority_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch, stock=False)
    evidence = analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)
    assert evidence.state == "exact-vendor-sd-evidence-verified-stock-recovery-missing"
    assert (
        f"No exact held stock {profile.vendor_model} sd2nand recovery archive was found; "
        "no stock-to-VNish DTB layout comparison is proven for this target."
    ) in evidence.blockers
    assert not any(
        "stock recovery DTB and VNish DTB both expose" in blocker for blocker in evidence.blockers
    )
    report = tmp_path / "am3-evidence.json"

    created = write_am3_bb_install_evidence_report(evidence, report)
    saved = json.loads(created.read_text(encoding="utf-8"))
    assert saved["stock_recovery_archive"] is None
    assert saved["stock_recovery_dtb_nand_geometry"] == []
    assert saved["stock_layout_sources_conflict"] is False
    assert saved["persistent_install_authorized"] is False
    assert saved["raw_nand_write_authorized"] is False
    with pytest.raises(Am3BbEvidenceError, match="must not already exist"):
        write_am3_bb_install_evidence_report(evidence, report)


def test_symlink_source_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    profile, _ = _fixture_profile(tmp_path, monkeypatch)
    source = (
        tmp_path / "research/firmware-archive/vnish-farm-2026-05-01" / profile.vnish_archive
    )
    backing = tmp_path / "backing.tar.gz"
    source.replace(backing)
    try:
        source.symlink_to(backing)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")
    with pytest.raises(Am3BbEvidenceError, match="non-symlink"):
        analyze_am3_bb_install_evidence(tmp_path, board_target=profile.target)
