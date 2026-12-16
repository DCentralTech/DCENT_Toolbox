# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""I04 desk fault matrix for the CV1835 eMMC recovery/install transaction.

Every proof here runs against the simulated-eMMC fixtures in
``tests/cv_emmc_model.py`` — no hardware, no USB, no block device, no
network.  The matrix covers: artifact-contract byte pins, artifact
verification refusals, authority gating (EvidenceOnly posture), fail-closed
identity/layout refusals BEFORE the first mutation, the positive install
path, resume after every modeled interruption point, readback-mismatch
stop-and-restore, explicit factory-restore round trips, and boot
confirmation.  Held-corpus pins are exercised when the held bytes are
present and skipped when they are not.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import zlib

import pytest

from dcent_toolbox.core.cv1835_emmc_install_transaction import (
    BOARD_TARGETS,
    CV1835_EMMC_WINDOWS,
    EMMC_SIZE_BYTES,
    EMMC_SIZE_KIB,
    GPT_REGION_END_LBA,
    M1_SELECTOR_BOARD_TARGETS,
    PRESERVED_WINDOWS,
    REVERSIBLE_P3_OVERLAY_WRITABLE_WINDOWS,
    SECTOR,
    STOCK_UPDATE_SCRIPT_RELATIVE_PATH,
    STOCK_UPDATE_SCRIPT_SHA256,
    WRITABLE_WINDOWS,
    CvEmmcTransactionError,
    CvInstallArtifact,
    CvInstallAuthority,
    CvInstallAuthorityRefused,
    Journal,
    LbaSparseImage,
    build_cv_install_artifact,
    build_reversible_p3_overlay_artifact,
    confirm_dcent_boot,
    cv1835_artifact_contract,
    execute_cv_install,
    execute_install_transaction,
    execute_reversible_p3_overlay_transaction,
    mint_cv_install_authority,
    prepare_install_transaction,
    prepare_reversible_p3_overlay_transaction,
    restore_factory_state,
    resume_install_transaction,
    validate_reversible_p3_artifact,
    verify_cimg_framing,
    window_by_name,
)
from tests.cv_emmc_model import (
    PowerLoss,
    build_dcent_artifact,
    build_stock_cv_unit,
)

# Linked worktrees keep the held corpus in the main tree. This changes only
# read-only test inputs; code, matrix policy, and temporary outputs stay local.
REPO_ROOT = Path(os.environ.get("DCENT_TEST_HELD_ROOT", Path(__file__).resolve().parents[3]))
MATRIX_PATH = (Path(__file__).resolve().parents[1] / "src" / "dcent_toolbox"
               / "data" / "hardware_enablement_matrix.json")
HELD_BUNDLE_PATH = (REPO_ROOT / "knowledge-base" / "firmware-archive"
                    / "vnish-farm-2026-05-01" / "stock" / "x19" / "s19kpro"
                    / "s19k-pro-release-sd2nand-cvctrl-202311151447.tar.gz")

AUTHORITY_NOTE = "desk-test authority (matrix row promotion is operator work)"


def promoted_matrix_dict(board_target="cv1835-s19jpro", **overrides) -> dict:
    """A schema-4 enablement matrix whose cvitek row is fully promoted.

    The row is COMPLETE and passes the canonical strict reader
    (``load_enablement_matrix``) including every cross-facet derivation:
    ``persistent_update_allowed=True`` is only expressible with
    ``update_maturity=production`` + ``artifact_kind=sysupgrade`` + a
    sysupgrade ``update_mechanism`` — a bare tier flip cannot construct it.
    Overriding back to HEAD-consistent values (e.g.
    ``install_authorization="denied", update_maturity="not_implemented",
    artifact_kind="none", artifact_maturity="not_implemented",
    public_beta_install=False, persistent_update_allowed=False,
    update_mechanism="emmc_content_selector_evidence_only"``) yields the
    refused-at-HEAD shape.
    """
    row = {
        "board_target": board_target,
        "family": "cvitek",
        "storage_topology": "single_slot",
        "update_mechanism": "host_rootfs_window",
        "update_maturity": "production",
        "install_authorization": "public_beta",
        "recovery_maturity": "evidence_only",
        "artifact_kind": "sysupgrade",
        "artifact_maturity": "production",
        "external_media_mode": "none",
        "external_media_maturity": "not_implemented",
        "external_media_authorization": "denied",
        "external_media_write_allowed": False,
        "public_beta_install": True,
        "persistent_update_allowed": True,
        "transport": "uart_trans",
    }
    row.update(overrides)
    return {"schema": 4, "targets": [row]}


def write_matrix(tmp_dir, matrix: dict) -> Path:
    path = Path(tmp_dir) / "matrix.json"
    path.write_text(json.dumps(matrix), encoding="utf-8")
    return path


def mint_desk_authority(board_target="cv1835-s19jpro", **overrides) -> CvInstallAuthority:
    """Mint a desk authority through the REAL canonical minting path.

    The transaction body requires A minted authority; minting one from the
    REAL bundled matrix refuses at HEAD (tested below).  A synthetic
    promoted matrix — itself loadable by the canonical strict reader — is
    therefore minted through :func:`mint_cv_install_authority`, so the desk
    tests exercise the same digest-bound typed-facet authority a real
    operator promotion would produce.
    """
    import tempfile

    with tempfile.TemporaryDirectory(prefix="cv-authority-") as tmp:
        path = write_matrix(tmp, promoted_matrix_dict(board_target, **overrides))
        return mint_cv_install_authority(path, board_target)


def desk_authority(board_target="cv1835-s19jpro") -> CvInstallAuthority:
    """Backwards-compatible alias: a canonically minted desk authority."""
    return mint_desk_authority(board_target)


def fresh_transaction(tmp_path: Path, *, cimg_kernel: bool = False):
    """Factory-state unit + DCENT artifact + prepared workspace."""
    adapter = build_stock_cv_unit()
    artifact = build_dcent_artifact(cimg_kernel=cimg_kernel)
    workspace = tmp_path / "cv-tx"
    prepare_install_transaction(adapter, artifact, workspace,
                                authority=desk_authority())
    return adapter, artifact, workspace


PROMOTED_0110_CV_TARGETS = frozenset({
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s19xp",
    "cv1835-s19jxp",
    "cv1835-t21",
    "cv1835-s21plus-hydro",
})


@pytest.mark.parametrize(("target", "model_key", "subtype"), (
    ("cv1835-s19jxp", "s19j-xp", "CVCtrl_BHB56XXX"),
    ("cv1835-s19pro", "s19pro", "CVCtrl_BHB42XXX"),
))
def test_exact_stock_variants_do_not_need_the_s19j_pro_target(target, model_key, subtype):
    artifact = build_cv_install_artifact(
        model_key=model_key, board_targets=[target], subtype=subtype,
        payloads={"kernel": bytes(SECTOR)}, expected_dcent_fingerprint="test fixture",
    ).verified()
    assert artifact.board_targets == {target}
    assert desk_authority(target).board_target == target
    if target in PROMOTED_0110_CV_TARGETS:
        auth = mint_cv_install_authority(MATRIX_PATH, target)
        assert auth.board_target == target
    else:
        with pytest.raises(CvInstallAuthorityRefused, match="not promoted|holds 0 rows"):
            mint_cv_install_authority(MATRIX_PATH, target)


# --------------------------------------------------------------------------
# 1. Artifact-contract byte pins (Deliverable 1)
# --------------------------------------------------------------------------


def test_contract_window_map_is_byte_precise() -> None:
    pinned = {
        ("p1", "kernel"): (8192, 32768),
        ("p2", "marker"): (40960, 2048),
        ("p3", "minerfs"): (43008, 65536),
        ("p4", "sig"): (108544, 4096),
        ("p5", "config"): (112640, 17824),
        ("p6", "miner"): (130464, 17824),
        ("p7", "nvdata"): (148288, 2097152),
    }
    observed = {(w.part, w.name): (w.start_lba, w.size_lbas)
                for w in CV1835_EMMC_WINDOWS}
    assert observed == pinned
    assert window_by_name("kernel").start_byte == 0x00400000
    assert window_by_name("kernel").size_bytes == 0x01000000
    assert window_by_name("marker").start_byte == 0x01400000
    assert window_by_name("minerfs").start_byte == 0x01500000
    assert window_by_name("minerfs").size_bytes == 0x02000000
    assert window_by_name("sig").start_byte == 0x03500000
    assert window_by_name("sig").size_bytes == 0x00200000
    assert window_by_name("config").size_bytes == 8912 * 1024
    assert window_by_name("miner").start_byte == 130464 * 512
    assert window_by_name("nvdata").size_bytes == 1024 * 1024 * 1024


def test_contract_window_roles_split_writable_from_preserved() -> None:
    assert [w.name for w in WRITABLE_WINDOWS] == ["kernel", "minerfs", "sig"]
    assert [w.name for w in PRESERVED_WINDOWS] == [
        "marker", "config", "miner", "nvdata",
    ]
    for window in CV1835_EMMC_WINDOWS:
        assert window.role in ("writable", "preserved")


def test_contract_forbids_the_boot_chain_explicitly() -> None:
    contract = cv1835_artifact_contract()
    joined = " ".join(contract.forbidden_regions)
    assert "gpt" in joined and "fip.bin" in joined and "ramboot.itb" in joined
    assert GPT_REGION_END_LBA == 8192  # first kernel LBA
    assert contract.cimg_destination_lbas == {
        "boot.emmc": 8192, "gpt.img": 0, "minerfs.gz": 43008, "sig.bin": 108544,
    }


def test_contract_pins_emmc_geometry_and_sector() -> None:
    contract = cv1835_artifact_contract()
    assert contract.sector == 512
    assert contract.emmc_size_kib == EMMC_SIZE_KIB == 3_700_000
    assert EMMC_SIZE_BYTES == 3_788_800_000
    assert contract.platform == "cv" and contract.soc == "cv1835"


def test_contract_records_stock_update_semantics_and_script_pin() -> None:
    contract = cv1835_artifact_contract()
    joined = " ".join(contract.stock_update_semantics)
    assert "FileParser" in joined and "blkdiscard" in joined and "sync" in joined
    assert "no backup and no readback" in joined
    assert contract.stock_update_script_sha256 == STOCK_UPDATE_SCRIPT_SHA256
    assert "updateporc.sh" in contract.to_dict()["stock_update_script"]


def test_contract_requirements_cover_the_transaction_ladder() -> None:
    contract = cv1835_artifact_contract()
    joined = " | ".join(contract.requirements)
    for token in ("authority", "identity gate", "GPT topology gate",
                  "backup", "independent readback", "resume",
                  "factory restore", "no reboot"):
        assert token in joined
    assert contract.to_dict()["schema"] == "dcent-toolbox.cv1835-install-artifact/v1"


# --------------------------------------------------------------------------
# 2. Artifact verification refusals
# --------------------------------------------------------------------------


def test_artifact_round_trip_verifies() -> None:
    artifact = build_dcent_artifact()
    assert artifact.verified() is artifact
    assert CvInstallArtifact(
        model_key=artifact.model_key, board_targets=artifact.board_targets,
        subtype=artifact.subtype, payloads=dict(artifact.payloads),
        expected_dcent_fingerprint=artifact.expected_dcent_fingerprint,
        manifest_sha256=artifact.manifest_sha256,
    ).manifest_sha256 == artifact.manifest_sha256


def test_artifact_manifest_digest_gates_wrong_payload() -> None:
    artifact = build_dcent_artifact()
    broken = CvInstallArtifact(
        model_key=artifact.model_key, board_targets=artifact.board_targets,
        subtype=artifact.subtype, payloads=dict(artifact.payloads),
        expected_dcent_fingerprint=artifact.expected_dcent_fingerprint,
        manifest_sha256="0" * 64,
    )
    with pytest.raises(CvEmmcTransactionError, match="wrong-artifact"):
        broken.verified()


def test_artifact_refuses_preserved_and_unknown_windows() -> None:
    bad = build_cv_install_artifact(
        model_key="s19j-xp", board_targets=["cv1835-s19jpro"], subtype="CVCtrl",
        payloads={"config": b"\x01" * SECTOR,
                  "kernel": b"\x02" * SECTOR},
        expected_dcent_fingerprint="fp",
    )
    with pytest.raises(CvEmmcTransactionError, match="non-writable"):
        bad.verified()
    unknown = build_cv_install_artifact(
        model_key="s19j-xp", board_targets=["cv1835-s19jpro"], subtype="CVCtrl",
        payloads={"gpt": b"\x03" * SECTOR},
        expected_dcent_fingerprint="fp",
    )
    with pytest.raises(CvEmmcTransactionError, match="non-writable"):
        unknown.verified()


def test_artifact_refuses_oversized_and_unaligned_payloads() -> None:
    kernel = window_by_name("kernel")
    oversized = build_cv_install_artifact(
        model_key="s19j-xp", board_targets=["cv1835-s19jpro"], subtype="CVCtrl",
        payloads={"kernel": b"\x05" * (kernel.size_bytes + SECTOR)},
        expected_dcent_fingerprint="fp",
    )
    with pytest.raises(CvEmmcTransactionError, match="bytes but window"):
        oversized.verified()
    unaligned = build_cv_install_artifact(
        model_key="s19j-xp", board_targets=["cv1835-s19jpro"], subtype="CVCtrl",
        payloads={"kernel": b"\x05" * (SECTOR + 1)},
        expected_dcent_fingerprint="fp",
    )
    with pytest.raises(CvEmmcTransactionError, match="sector aligned"):
        unaligned.verified()


def test_artifact_refuses_missing_identity_binding() -> None:
    for mutation in ({"model_key": ""}, {"subtype": ""},
                     {"board_targets": []},
                     {"board_targets": ["am3-s19k"]}):
        fields = dict(
            model_key="s19j-xp", board_targets=["cv1835-s19jpro"],
            subtype="CVCtrl", payloads={"kernel": b"\x06" * SECTOR},
            expected_dcent_fingerprint="fp",
        )
        fields.update(mutation)
        with pytest.raises(CvEmmcTransactionError):
            build_cv_install_artifact(**fields).verified()


def test_cimg_framing_accepts_kernel_and_refuses_framing_drift() -> None:
    artifact = build_dcent_artifact(cimg_kernel=True)
    declared = verify_cimg_framing(artifact.payloads["kernel"], member="kernel")
    assert declared["image_name"] == "kernel"
    assert declared["destination_lba"] == 8192
    # CRC tampering
    payload = bytearray(artifact.payloads["kernel"])
    payload[-1] ^= 0x01
    with pytest.raises(CvEmmcTransactionError, match="CRC32"):
        verify_cimg_framing(bytes(payload), member="kernel")
    # destination drift
    inner = artifact.payloads["kernel"][0x80:]
    header = bytearray(artifact.payloads["kernel"][:0x80])
    struct.pack_into("<I", header, 0x48, 43008)  # minerfs destination
    struct.pack_into("<I", header, 0x4C, zlib.crc32(inner) & 0xFFFFFFFF)
    with pytest.raises(CvEmmcTransactionError, match="destination LBA"):
        verify_cimg_framing(bytes(header) + inner, member="kernel")


def _wrap_cimg(role: str, body: bytes) -> bytes:
    window = window_by_name(role)
    header = bytearray(128)
    header[:4] = b"CIMG"
    struct.pack_into("<IIII", header, 4, 1, 64, 1, 64 + len(body))
    header[20:20 + len(role)] = role.encode()
    struct.pack_into("<IIII", header, 64, 1, len(body), window.start_lba, zlib.crc32(body))
    return bytes(header) + body


def test_cimg_capacity_applies_to_inner_bytes_and_role() -> None:
    source = build_dcent_artifact()
    args = dict(model_key=source.model_key, board_targets=source.board_targets, subtype=source.subtype,
                expected_dcent_fingerprint=source.expected_dcent_fingerprint)
    full = b"S" * window_by_name("sig").size_bytes
    assert build_cv_install_artifact(**args, payloads={"sig": _wrap_cimg("sig", full)}).verified()
    with pytest.raises(CvEmmcTransactionError, match="bytes but window"):
        build_cv_install_artifact(**args, payloads={"sig": _wrap_cimg("sig", full + b"X")}).verified()
    with pytest.raises(CvEmmcTransactionError, match="differs from artifact window"):
        build_cv_install_artifact(**args, payloads={"kernel": _wrap_cimg("sig", b"valid")}).verified()
    with pytest.raises(CvEmmcTransactionError, match="is empty"):
        build_cv_install_artifact(**args, payloads={"sig": _wrap_cimg("sig", b"")}).verified()


def _kernel_cimg_transaction(tmp_path: Path, content: bytes):
    adapter = build_stock_cv_unit()
    source = build_dcent_artifact()
    wrapped = _wrap_cimg("kernel", content)
    artifact = build_cv_install_artifact(
        model_key=source.model_key, board_targets=source.board_targets, subtype=source.subtype,
        payloads={"kernel": wrapped}, expected_dcent_fingerprint=source.expected_dcent_fingerprint,
    )
    workspace = tmp_path / "workspace"
    authority = desk_authority()
    prepare_install_transaction(adapter, artifact, workspace, authority)
    return adapter, artifact, workspace, authority


def test_cimg_prepare_keeps_source_install_writes_inner_and_erased_tail(tmp_path: Path) -> None:
    content = b"K" * (SECTOR + 23)
    adapter, artifact, workspace, authority = _kernel_cimg_transaction(tmp_path, content)
    prepared = json.loads((workspace / "prepared.json").read_text())
    wrapped = artifact.payloads["kernel"]
    assert prepared["source_lengths"] == {"kernel": len(wrapped)}
    assert LbaSparseImage.load(workspace / "source" / "kernel").read()[:len(wrapped)] == wrapped
    assert execute_install_transaction(adapter, artifact, workspace, authority, confirmed=True)["mutations_performed"] == 1
    observed = adapter.capture_window("p1")
    assert observed.sectors == {0: content[:SECTOR], 1: content[SECTOR:].ljust(SECTOR, b"\xff")}
    for event in Journal(workspace).history():
        if event["state"] == "window_p1_write_verified":
            assert event["detail"]["partition_payload"] is True


def test_changed_cimg_source_length_stops_before_erase(tmp_path: Path) -> None:
    adapter, artifact, workspace, authority = _kernel_cimg_transaction(tmp_path, b"K" * (SECTOR + 23))
    path = workspace / "prepared.json"
    prepared = json.loads(path.read_text())
    del prepared["source_lengths"]
    path.write_text(json.dumps(prepared))
    with pytest.raises(CvEmmcTransactionError, match="CIMG container length"):
        execute_install_transaction(adapter, artifact, workspace, authority, confirmed=True)
    assert not adapter.mutations


def _legacy_cimg_transaction(tmp_path: Path):
    content = b"K" * (2 * SECTOR - 128)  # The historical writer required container alignment.
    adapter, artifact, workspace, authority = _kernel_cimg_transaction(tmp_path, content)
    path = workspace / "prepared.json"
    prepared = json.loads(path.read_text())
    del prepared["source_lengths"]
    path.write_text(json.dumps(prepared))
    original = LbaSparseImage.from_bytes(artifact.payloads["kernel"])
    journal = Journal(workspace)
    journal.append("window_p1_write_started", {"window": "kernel"})
    adapter.discard_window("p1")
    adapter.write_window("p1", LbaSparseImage(window_by_name("kernel").size_lbas, SECTOR, original.sectors))
    journal.append("window_p1_write_verified", {"window": "kernel", "fill": "0xff"})
    journal.append("dcent_installed_boot_pending", {"board_target": adapter.board_target})
    return adapter, artifact, workspace, authority, content


def test_legacy_verified_wrapper_has_a_confirmed_idempotent_repair(tmp_path: Path) -> None:
    adapter, artifact, workspace, authority, content = _legacy_cimg_transaction(tmp_path)
    previous = adapter.mutations.copy()
    assert resume_install_transaction(adapter, workspace, authority)["state"] == "refused_before_write"
    with pytest.raises(CvEmmcTransactionError, match="historical CIMG"):
        confirm_dcent_boot(adapter, workspace, observed_fingerprint=artifact.expected_dcent_fingerprint)
    assert adapter.mutations == previous
    repaired = resume_install_transaction(adapter, workspace, authority, confirmed=True)
    assert repaired["state"] == "dcent_installed_boot_pending" and repaired["mutations_performed"] == 1
    assert adapter.capture_window("p1").sectors == {0: content[:SECTOR], 1: content[SECTOR:].ljust(SECTOR, b"\xff")}
    assert resume_install_transaction(adapter, workspace, authority, confirmed=True)["mutations_performed"] == 0
    assert confirm_dcent_boot(adapter, workspace, observed_fingerprint=artifact.expected_dcent_fingerprint)[
        "state"] == "dcent_boot_observed"


def test_legacy_verified_wrapper_can_restore_exact_before_image(tmp_path: Path) -> None:
    adapter, _, workspace, authority, _ = _legacy_cimg_transaction(tmp_path)
    restored = restore_factory_state(adapter, workspace, authority)
    assert restored["state"] == "restored_factory_state_after_fault" and restored["mutations_performed"] == 1
    assert adapter.capture_window("p1").equals(LbaSparseImage.load(workspace / "before" / "p1"))
    assert {part for _, part in adapter.mutations} == {"p1"}


# --------------------------------------------------------------------------
# 3. Authority gating (EvidenceOnly posture)
# --------------------------------------------------------------------------


@pytest.mark.parametrize("board_target", sorted(BOARD_TARGETS))
def test_matrix_denies_every_cv_target_at_head(board_target: str) -> None:
    if board_target in PROMOTED_0110_CV_TARGETS:
        auth = mint_cv_install_authority(MATRIX_PATH, board_target)
        assert auth.board_target == board_target
    else:
        with pytest.raises(CvInstallAuthorityRefused,
                           match=r"(holds 0 rows|not promoted)"):
            mint_cv_install_authority(MATRIX_PATH, board_target)


def test_matrix_denies_the_one_registered_cv_row_explicitly() -> None:
    for uncaptured in ("cv1835-u3s19xph", "cv1835-u3s19xpplush"):
        with pytest.raises(CvInstallAuthorityRefused, match=r"not a CV1835 target|not promoted"):
            mint_cv_install_authority(MATRIX_PATH, uncaptured)


def test_matrix_mint_refuses_foreign_targets() -> None:
    with pytest.raises(CvInstallAuthorityRefused, match="not a CV1835"):
        mint_cv_install_authority(MATRIX_PATH, "am3-s19k")


def test_mint_succeeds_only_from_a_promoted_row(tmp_path: Path) -> None:
    path = write_matrix(tmp_path, promoted_matrix_dict())
    authority = mint_cv_install_authority(path, "cv1835-s19jpro")
    assert authority.board_target == "cv1835-s19jpro"
    assert authority.matrix_row_sha256
    unpromoted = promoted_matrix_dict(
        "cv1835-s19jpro",
        install_authorization="denied",
        update_maturity="not_implemented",
        update_mechanism="emmc_content_selector_evidence_only",
        artifact_kind="none",
        artifact_maturity="not_implemented",
        public_beta_install=False,
        persistent_update_allowed=False,
    )
    path.write_text(json.dumps(unpromoted), encoding="utf-8")
    with pytest.raises(CvInstallAuthorityRefused, match="not promoted"):
        mint_cv_install_authority(path, "cv1835-s19jpro")


# --------------------------------------------------------------------------
# 3b. Authority minting through the canonical reader (round-4 defect closure)
# --------------------------------------------------------------------------


def test_promoted_fixture_is_loadable_by_the_canonical_reader() -> None:
    """The desk promotion fixture is a REAL schema-4 matrix, not a shortcut:
    the canonical strict reader accepts it and yields the typed facets."""
    from dcent_toolbox.core.dcentos_install_matrix import (
        load_enablement_matrix,
        policy_for,
    )

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        rows = load_enablement_matrix(write_matrix(tmp, promoted_matrix_dict()))
    row = policy_for("cv1835-s19jpro", rows)
    assert row is not None
    assert row.family == "cvitek"
    assert row.install_authorization == "public_beta"
    assert row.persistent_update_allowed is True


def test_mint_binds_the_full_typed_row_snapshot_and_digest(tmp_path: Path) -> None:
    path = write_matrix(tmp_path, promoted_matrix_dict())
    authority = mint_cv_install_authority(path, "cv1835-s19jpro")
    from dcent_toolbox.core.dcentos_install_matrix import HardwareEnablementRow
    from dataclasses import fields as dc_fields

    canonical_fields = {f.name for f in dc_fields(HardwareEnablementRow)}
    assert set(authority.matrix_row_snapshot) == canonical_fields
    assert authority.matrix_row_snapshot["install_authorization"] == "public_beta"
    assert authority.matrix_row_snapshot["persistent_update_allowed"] is True
    # digest binds the exact snapshot bytes (same canonicalization)
    digest = hashlib.sha256(json.dumps(
        dict(authority.matrix_row_snapshot), sort_keys=True,
        separators=(",", ":")).encode() + b"\n").hexdigest()
    assert authority.matrix_row_sha256 == digest
    authority.validate_binding()  # idempotent re-validation passes


@pytest.mark.parametrize("tier", ["public_beta", "production"])
def test_mint_admits_each_canonical_promoted_tier(
        tmp_path: Path, tier: str) -> None:
    path = write_matrix(tmp_path, promoted_matrix_dict(install_authorization=tier))
    authority = mint_cv_install_authority(path, "cv1835-s19jpro")
    assert authority.matrix_row_snapshot["install_authorization"] == tier


@pytest.mark.parametrize("tier", ["denied", "lab_only"])
def test_mint_refuses_denied_and_lab_only_tiers(
        tmp_path: Path, tier: str) -> None:
    """``lab_only`` is a canonical value but NEVER a persistent-writer
    authority; ``denied`` is HEAD.  Both refuse (fail-closed)."""
    matrix = promoted_matrix_dict(
        install_authorization=tier,
        # public_beta_install requires tier in {public_beta, production}
        public_beta_install=False,
    )
    if tier == "denied":
        matrix["targets"][0].update(
            update_maturity="not_implemented",
            update_mechanism="emmc_content_selector_evidence_only",
            artifact_kind="none",
            artifact_maturity="not_implemented",
            persistent_update_allowed=False,
        )
    else:  # lab_only: a loader-consistent sysupgrade row that stays lab-only
        matrix["targets"][0]["update_maturity"] = "experimental"
    path = write_matrix(tmp_path, matrix)
    with pytest.raises(CvInstallAuthorityRefused, match="not promoted"):
        mint_cv_install_authority(path, "cv1835-s19jpro")


def test_mint_refuses_admitted_tier_without_the_writer_facet(
        tmp_path: Path) -> None:
    """public_beta + artifact_kind=sdcard_payload: the canonical reader
    derives persistent_update_allowed=False, so minting refuses — a tier
    label alone never authorizes a persistent eMMC write."""
    matrix = promoted_matrix_dict(
        artifact_kind="sdcard_payload",
        persistent_update_allowed=False,
    )
    path = write_matrix(tmp_path, matrix)
    with pytest.raises(CvInstallAuthorityRefused, match="not promoted"):
        mint_cv_install_authority(path, "cv1835-s19jpro")


def test_mint_refuses_unreadable_schema_drifted_or_corrupt_matrices(
        tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(CvInstallAuthorityRefused, match="fail-closed"):
        mint_cv_install_authority(bad, "cv1835-s19jpro")
    partial = tmp_path / "partial.json"
    partial.write_text(json.dumps({
        "schema": 4, "targets": [{
            "board_target": "cv1835-s19jpro", "family": "cvitek",
            "install_authorization": "public_beta",
            "public_beta_install": True,
            "persistent_update_allowed": True,
        }],
    }), encoding="utf-8")
    with pytest.raises(CvInstallAuthorityRefused, match="fail-closed"):
        mint_cv_install_authority(partial, "cv1835-s19jpro")
    missing = tmp_path / "missing.json"
    with pytest.raises(CvInstallAuthorityRefused, match="fail-closed"):
        mint_cv_install_authority(missing, "cv1835-s19jpro")


def _authority_digest(snapshot: dict) -> str:
    return hashlib.sha256(json.dumps(
        dict(snapshot), sort_keys=True, separators=(",", ":")).encode()
        + b"\n").hexdigest()


def test_stale_authorized_literal_can_no_longer_build_an_authority() -> None:
    """Round-4 REVIEW_BOOTSTRAP regression pin: the retired ``"authorized"``
    literal (never a canonical matrix value) must refuse at CONSTRUCTION,
    even with a self-consistent digest and every facet looking promoted."""
    stale = dict(promoted_matrix_dict()["targets"][0])
    stale["install_authorization"] = "authorized"
    with pytest.raises(CvInstallAuthorityRefused, match="admitted tier"):
        CvInstallAuthority(
            board_target="cv1835-s19jpro",
            matrix_row_snapshot=stale,
            matrix_row_sha256=_authority_digest(stale),
            evidence_ids=("stale-literal",),
        )


@pytest.mark.parametrize("tamper", ["facet_flip", "extra_key", "digest", "target"])
def test_authority_digest_binding_negatives_refuse(tamper: str) -> None:
    """The snapshot/digest binding is validated, not trusted: flipping a
    facet with a recomputed digest, appending a non-canonical key, corrupting
    the digest, or swapping board_target all refuse at construction."""
    snapshot = dict(promoted_matrix_dict()["targets"][0])
    digest = _authority_digest(snapshot)
    if tamper == "facet_flip":
        snapshot["install_authorization"] = "denied"
        digest = _authority_digest(snapshot)  # digest re-bound: still refuses
        match = "admitted tier"
    elif tamper == "extra_key":
        snapshot["_desk"] = AUTHORITY_NOTE
        digest = _authority_digest(snapshot)
        match = "canonical enablement-matrix row"
    elif tamper == "digest":
        digest = "0" * 64
        match = "does not bind"
    else:  # target: snapshot names a different row than the field claims
        snapshot["board_target"] = "cv1835-s19kpro"
        digest = _authority_digest(snapshot)
        match = "differs from its matrix row snapshot"
    with pytest.raises(CvInstallAuthorityRefused, match=match):
        CvInstallAuthority(
            board_target="cv1835-s19jpro",
            matrix_row_snapshot=snapshot,
            matrix_row_sha256=digest,
            evidence_ids=("tamper-probe",),
        )


def test_gate_revalidates_a_post_mint_tampered_authority(tmp_path: Path) -> None:
    """Use-site defense: an authority mutated after minting (frozen-dataclass
    bypass / journal tamper) refuses at EVERY transaction entry, before any
    contact or mutation."""
    authority = mint_desk_authority()
    object.__setattr__(authority, "matrix_row_snapshot", {
        **authority.matrix_row_snapshot,
        "install_authorization": "production",  # silent self-promotion
    })
    adapter = build_stock_cv_unit()
    artifact = build_dcent_artifact()
    with pytest.raises(CvInstallAuthorityRefused, match="does not bind"):
        prepare_install_transaction(adapter, artifact, tmp_path / "cv-tx",
                                    authority=authority)
    # a valid prepare, then the tampered authority at the later entries
    workspace = tmp_path / "cv-tx2"
    prepare_install_transaction(adapter, artifact, workspace,
                                authority=mint_desk_authority())
    with pytest.raises(CvInstallAuthorityRefused, match="does not bind"):
        execute_install_transaction(adapter, artifact, workspace,
                                    authority=authority, confirmed=True)
    with pytest.raises(CvInstallAuthorityRefused, match="does not bind"):
        resume_install_transaction(adapter, workspace, authority=authority,
                                   confirmed=True)
    with pytest.raises(CvInstallAuthorityRefused, match="does not bind"):
        restore_factory_state(adapter, workspace, authority=authority)
    assert all(m[0] not in ("write_window", "discard_window")
               for m in adapter.mutations)  # refused BEFORE any mutation


def test_head_refusal_posture_is_unchanged_by_the_canonical_reader() -> None:
    """Fail-closed invariant: the REAL bundled matrix refuses uncaptured CV
    targets, and no adapter contact happens without a minted authority."""
    with pytest.raises(CvInstallAuthorityRefused):
        mint_cv_install_authority(MATRIX_PATH, "cv1835-u3s19xph")
    envelope = execute_cv_install(adapter=None, artifact=None, workspace=None,
                                  authority=None)
    assert envelope["state"] == "refused_before_write"
    assert envelope["device_contact"] == "none"
    assert envelope["mutations_performed"] == 0


def test_envelope_refuses_without_any_runtime_surface() -> None:
    envelope = execute_cv_install()
    assert envelope["state"] == "refused_before_write"
    assert envelope["device_contact"] == "none"
    assert envelope["network_contact"] == "none"
    assert envelope["mutations_performed"] == 0
    assert "runtime authority" in envelope["error"]
    assert "R16" in envelope["note"]


def test_execute_without_authority_refuses_before_any_mutation(
        tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(CvEmmcTransactionError, match="authority"):
        execute_install_transaction(adapter, artifact, workspace, None,
                                    confirmed=True)
    assert adapter.mutations == []


def test_authority_board_target_mismatch_refuses(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(CvEmmcTransactionError, match="authority board_target"):
        execute_install_transaction(
            adapter, artifact, workspace, desk_authority("cv1835-s19kpro"),
            confirmed=True)
    assert adapter.mutations == []


# --------------------------------------------------------------------------
# 4. Identity + layout gates: refusals BEFORE the first mutation
# --------------------------------------------------------------------------


def _gate_unit(**overrides) -> tuple:
    adapter = build_stock_cv_unit()
    artifact = build_dcent_artifact()
    for key, value in overrides.items():
        if key == "identity":
            adapter.identity = lambda value=value: value  # type: ignore[assignment]
        elif key == "fw_info":
            adapter.fw_info = value
        elif key == "subtype":
            adapter.subtype = value
        elif key == "gpt_rows":
            adapter.media.repartition(value)
    return adapter, artifact


def test_identity_gate_refuses_wrong_model_key_before_mutation(
        tmp_path: Path) -> None:
    adapter, artifact = _gate_unit()
    identity = adapter.identity()
    identity["model_key"] = "s19xp"
    adapter.fw_info = dict(adapter.fw_info, model="s19xp")
    adapter.identity = lambda: identity  # type: ignore[assignment]
    workspace = tmp_path / "ws"
    with pytest.raises(CvEmmcTransactionError, match="model_key"):
        prepare_install_transaction(adapter, artifact, workspace,
                                    authority=desk_authority())
    assert adapter.mutations == []


def test_identity_gate_refuses_foreign_platform_and_soc(tmp_path: Path) -> None:
    for field, value in (("platform", "aml"), ("soc", "s905d")):
        adapter, artifact = _gate_unit()
        identity = adapter.identity()
        identity[field] = value
        adapter.identity = lambda identity=identity: identity  # type: ignore[assignment]
        with pytest.raises(CvEmmcTransactionError, match="refusing"):
            prepare_install_transaction(adapter, artifact,
                                        tmp_path / f"ws-{field}",
                                        authority=desk_authority())
        assert adapter.mutations == []


def test_identity_gate_refuses_wrong_emmc_size(tmp_path: Path) -> None:
    adapter, artifact = _gate_unit()
    identity = adapter.identity()
    identity["emmc_size_bytes"] = EMMC_SIZE_BYTES + 512
    adapter.identity = lambda: identity  # type: ignore[assignment]
    with pytest.raises(CvEmmcTransactionError, match="eMMC witness"):
        prepare_install_transaction(adapter, artifact, tmp_path / "ws",
                                    authority=desk_authority())
    assert adapter.mutations == []


def test_identity_gate_refuses_subtype_and_fw_info_drift(tmp_path: Path) -> None:
    adapter, artifact = _gate_unit(subtype="NotCV")
    with pytest.raises(CvEmmcTransactionError, match="subtype"):
        prepare_install_transaction(adapter, artifact, tmp_path / "ws-a",
                                    authority=desk_authority())
    assert adapter.mutations == []
    adapter, artifact = _gate_unit()
    adapter.fw_info = dict(adapter.fw_info, platform="aml")
    with pytest.raises(CvEmmcTransactionError, match="fw-info"):
        prepare_install_transaction(adapter, artifact, tmp_path / "ws-b",
                                    authority=desk_authority())
    assert adapter.mutations == []


def test_identity_gate_requires_complete_identity(tmp_path: Path) -> None:
    adapter, artifact = _gate_unit()
    identity = adapter.identity()
    del identity["emmc_device"]
    adapter.identity = lambda: identity  # type: ignore[assignment]
    with pytest.raises(CvEmmcTransactionError, match="emmc_device"):
        prepare_install_transaction(adapter, artifact, tmp_path / "ws",
                                    authority=desk_authority())
    assert adapter.mutations == []


def test_gpt_gate_refuses_one_lba_drift_before_mutation(tmp_path: Path) -> None:
    adapter, artifact = _gate_unit()
    rows = [dict(row) for row in adapter.media.gpt_rows]
    rows[0]["size_lbas"] += 1
    adapter.media.repartition(rows)
    with pytest.raises(CvEmmcTransactionError, match="GPT"):
        prepare_install_transaction(adapter, artifact, tmp_path / "ws",
                                    authority=desk_authority())
    assert adapter.mutations == []


def test_gpt_gate_refuses_repartitioned_layout(tmp_path: Path) -> None:
    adapter, artifact = _gate_unit()
    adapter.media.repartition([
        {"name": "rootfs", "start_lba": 8192, "size_lbas": 100000},
        {"name": "data", "start_lba": 108192, "size_lbas": 100000},
    ])
    with pytest.raises(CvEmmcTransactionError, match="GPT"):
        prepare_install_transaction(adapter, artifact, tmp_path / "ws",
                                    authority=desk_authority())
    assert adapter.mutations == []


def test_workspace_refuses_double_preparation(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(CvEmmcTransactionError,
                       match="already holds a transaction"):
        prepare_install_transaction(adapter, artifact, workspace,
                                    authority=desk_authority())


# --------------------------------------------------------------------------
# 5. Positive install path
# --------------------------------------------------------------------------


def test_prepare_is_read_only_and_complete(tmp_path: Path) -> None:
    adapter = build_stock_cv_unit()
    artifact = build_dcent_artifact()
    before_capture = {w.part: adapter.media.capture_window(w.part)
                      for w in CV1835_EMMC_WINDOWS}
    workspace = tmp_path / "ws"
    result = prepare_install_transaction(adapter, artifact, workspace,
                                         authority=desk_authority())
    assert result["state"] == "prepared"
    assert result["mutations_performed"] == 0
    assert adapter.mutations == []  # capture is a read, not a mutation
    for window in CV1835_EMMC_WINDOWS:
        assert adapter.media.capture_window(window.part).equals(
            before_capture[window.part])
    assert (workspace / "prepared.json").is_file()
    for name in ("kernel", "minerfs", "sig"):
        assert (workspace / "source" / name / "index.json").is_file()
    for window in CV1835_EMMC_WINDOWS:
        assert (workspace / "before" / window.part / "index.json").is_file()


def test_full_install_reaches_boot_pending_and_verifies_readback(
        tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    factory = {w.part: adapter.media.capture_window(w.part)
               for w in PRESERVED_WINDOWS}
    result = execute_install_transaction(adapter, artifact, workspace,
                                         desk_authority(), confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"
    assert result["reboot_performed"] is False
    assert result["mutations_performed"] == 3
    for name in ("kernel", "minerfs", "sig"):
        expected = LbaSparseImage.from_bytes(artifact.payloads[name])
        observed = adapter.media.capture_window(window_by_name(name).part)
        assert observed.fill == "0xff"
        payload_lbas = len(artifact.payloads[name]) // SECTOR
        for index in range(payload_lbas):
            assert observed.sectors.get(index) == expected.sectors[index]
        for index in range(payload_lbas, observed.size_lbas):
            assert index not in observed.sectors  # erased tail
    for window in PRESERVED_WINDOWS:
        assert adapter.media.capture_window(window.part).equals(
            factory[window.part])


def test_execute_requires_explicit_confirmation(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    result = execute_install_transaction(adapter, artifact, workspace,
                                         desk_authority(), confirmed=False)
    assert result["state"] == "refused_before_write"
    assert adapter.mutations == []
    # the same workspace proceeds once confirmed
    result = execute_install_transaction(adapter, artifact, workspace,
                                         desk_authority(), confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"


def test_envelope_runs_end_to_end_with_all_surfaces(tmp_path: Path) -> None:
    adapter = build_stock_cv_unit()
    artifact = build_dcent_artifact()
    workspace = tmp_path / "ws"
    result = execute_cv_install(
        adapter=adapter, artifact=artifact, workspace=workspace,
        authority=desk_authority(), confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"


# --------------------------------------------------------------------------
# 6. Resume after every modeled interruption point
# --------------------------------------------------------------------------


@pytest.mark.parametrize("part,after_sectors", [
    ("p1", 0), ("p1", 5), ("p1", 15),
    ("p3", 0), ("p3", 9), ("p3", 23),
    ("p4", 0), ("p4", 2),
])
def test_power_loss_mid_window_resumes_and_settles(
        tmp_path: Path, part: str, after_sectors: int) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(PowerLoss):
        with _arm(adapter, power_loss_in_window=(part, after_sectors)):
            execute_install_transaction(adapter, artifact, workspace,
                                        desk_authority(), confirmed=True)
    resumed = resume_install_transaction(adapter, workspace, desk_authority(),
                                         confirmed=True)
    assert resumed["state"] == "dcent_installed_boot_pending"
    # every writable window ends write-verified against the artifact
    for name in ("kernel", "minerfs", "sig"):
        payload_lbas = len(artifact.payloads[name]) // SECTOR
        observed = adapter.media.capture_window(window_by_name(name).part)
        for index in range(payload_lbas):
            assert observed.sectors.get(index) is not None
        for index in range(payload_lbas, observed.size_lbas):
            assert index not in observed.sectors


def test_resume_does_not_rewrite_verified_windows(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    # drive p1 to verified, then tear p3
    with pytest.raises(PowerLoss):
        with _arm(adapter, power_loss_in_window=("p3", 4)):
            execute_install_transaction(adapter, artifact, workspace,
                                        desk_authority(), confirmed=True)
    kernel_writes = _mutation_count(adapter, ("write_window", "p1"))
    assert kernel_writes == 1
    resumed = resume_install_transaction(adapter, workspace, desk_authority(),
                                         confirmed=True)
    assert resumed["state"] == "dcent_installed_boot_pending"
    assert _mutation_count(adapter, ("write_window", "p1")) == 1  # NOT rewritten
    assert _mutation_count(adapter, ("write_window", "p3")) == 2  # torn + resume
    assert _mutation_count(adapter, ("write_window", "p4")) == 1


def test_transport_drop_mid_window_resumes(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(ConnectionError):
        with _arm(adapter, drop_in_window=("p4", 1)):
            execute_install_transaction(adapter, artifact, workspace,
                                        desk_authority(), confirmed=True)
    resumed = resume_install_transaction(adapter, workspace, desk_authority(),
                                         confirmed=True)
    assert resumed["state"] == "dcent_installed_boot_pending"
    assert _mutation_count(adapter, ("write_window", "p4")) == 2


def test_resume_without_confirmation_writes_nothing(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(PowerLoss):
        with _arm(adapter, power_loss_in_window=("p1", 2)):
            execute_install_transaction(adapter, artifact, workspace,
                                        desk_authority(), confirmed=True)
    ledger = list(adapter.mutations)
    result = resume_install_transaction(adapter, workspace, desk_authority(),
                                        confirmed=False)
    assert result["state"] == "refused_before_write"
    assert adapter.mutations == ledger  # nothing new


def test_resume_of_settled_transaction_is_a_no_op(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    execute_install_transaction(adapter, artifact, workspace, desk_authority(),
                                confirmed=True)
    ledger = list(adapter.mutations)
    result = resume_install_transaction(adapter, workspace, desk_authority(),
                                        confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"
    assert result["mutations_performed"] == 0
    assert adapter.mutations == ledger


def test_resume_refuses_a_foreign_unit(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(PowerLoss):
        with _arm(adapter, power_loss_in_window=("p1", 2)):
            execute_install_transaction(adapter, artifact, workspace,
                                        desk_authority(), confirmed=True)
    stranger = build_stock_cv_unit(board_target="cv1835-s19kpro",
                                   model="Antminer S19k Pro",
                                   model_key="s19kpro")
    with pytest.raises(CvEmmcTransactionError, match="mixed-identity"):
        resume_install_transaction(stranger, workspace, desk_authority(),
                                   confirmed=True)


def _arm(adapter, **kwargs):
    from tests.cv_emmc_model import armed

    return armed(adapter, **kwargs)


def _mutation_count(adapter, entry) -> int:
    return adapter.mutations.count(entry)


# --------------------------------------------------------------------------
# 7. Readback mismatch: stop, restore, never continue
# --------------------------------------------------------------------------


def test_silent_corruption_stops_and_restores_factory(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    factory = {w.part: adapter.media.capture_window(w.part)
               for w in CV1835_EMMC_WINDOWS}
    with _arm(adapter, corrupt_after_write=("p3", 7, 0x5A)):
        result = execute_install_transaction(adapter, artifact, workspace,
                                             desk_authority(), confirmed=True)
    assert result["state"] == "restored_factory_state_after_fault"
    assert result["reboot_performed"] is False
    assert "readback" in (result.get("error") or "")
    states = _journal_states(workspace)
    assert "attempt_failed" in states
    assert "restored_factory_state_after_fault" in states
    assert "dcent_installed_boot_pending" not in states
    assert _mutation_count(adapter, ("discard_window", "p4")) == 0
    # every window ended back at its factory bytes
    for window in CV1835_EMMC_WINDOWS:
        assert adapter.media.capture_window(window.part).equals(
            factory[window.part])


def test_preserved_window_tampering_between_prepare_and_execute_refuses(
        tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    nvdata = window_by_name("nvdata")
    adapter.media.sectors[nvdata.start_lba + 100] = b"\xef" * SECTOR
    with pytest.raises(CvEmmcTransactionError, match="preserved window"):
        execute_install_transaction(adapter, artifact, workspace,
                                    desk_authority(), confirmed=True)
    writes = [m for m in adapter.mutations if m[0] == "write_window"]
    discards = [m for m in adapter.mutations if m[0] == "discard_window"]
    assert writes == [] and discards == []  # refused BEFORE the first mutation


def test_corrupted_preserved_nvdata_backup_refuses_before_install(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    retained = workspace / "before" / "p7" / "sectors.bin"
    record = retained.read_bytes()
    retained.write_bytes(record[:-1] + bytes([record[-1] ^ 1]))
    with pytest.raises(CvEmmcTransactionError, match="retained sparse image digest"):
        execute_install_transaction(adapter, artifact, workspace, desk_authority(), confirmed=True)
    assert not adapter.mutations


def test_unknown_discard_fill_refuses_to_assume_the_tail(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with _arm(adapter, discard_fill_override="0x7f"):
        result = execute_install_transaction(adapter, artifact, workspace,
                                             desk_authority(), confirmed=True)
    # the install attempt AND its automatic restore both hit the unknown
    # fill (the override is armed for both), so the transaction lands in
    # explicit recovery_required with the media never written.
    assert result["state"] == "recovery_required"
    assert "erased fill" in (result.get("error") or "")
    assert "erased fill" in result["install_error"]
    assert "was restored" not in result.get("note", "")
    assert all(m[0] != "write_window" for m in adapter.mutations)
    # once the fault is gone, the explicit restore drive settles factory state
    restored = restore_factory_state(adapter, workspace, desk_authority())
    assert restored["state"] == "restored_factory_state_after_fault"


def _journal_states(workspace: Path) -> list:
    return Journal(workspace).states()


# --------------------------------------------------------------------------
# 8. Explicit factory restoration round trip
# --------------------------------------------------------------------------


def test_factory_restore_round_trip_is_byte_exact(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    factory = {w.part: adapter.media.capture_window(w.part)
               for w in CV1835_EMMC_WINDOWS}
    execute_install_transaction(adapter, artifact, workspace, desk_authority(),
                                confirmed=True)
    # windows now carry DCENT bytes
    assert not adapter.media.capture_window("p1").equals(factory["p1"])
    result = restore_factory_state(adapter, workspace, desk_authority())
    assert result["state"] == "restored_factory_state_after_fault"
    for window in CV1835_EMMC_WINDOWS:
        assert adapter.media.capture_window(window.part).equals(
            factory[window.part])
    # a restored transaction cannot be boot-confirmed
    with pytest.raises(CvEmmcTransactionError, match="boot_pending"):
        confirm_dcent_boot(adapter, workspace,
                           observed_fingerprint=artifact.expected_dcent_fingerprint)


def test_install_over_third_party_state_round_trips(tmp_path: Path) -> None:
    """Recovery posture: the unit already carries foreign bytes in the
    writable windows (before-image = whatever was captured at prepare)."""
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    kernel = window_by_name("kernel")
    for offset in range(0, 8):
        adapter.media.sectors[kernel.start_lba + offset] = b"\xde\xad" * (SECTOR // 2)
    prepare_capture = {w.part: adapter.media.capture_window(w.part)
                       for w in WRITABLE_WINDOWS}
    workspace2 = tmp_path / "ws2"
    prepare_install_transaction(adapter, artifact, workspace2,
                                authority=desk_authority())
    execute_install_transaction(adapter, artifact, workspace2, desk_authority(),
                                confirmed=True)
    restore = restore_factory_state(adapter, workspace2, desk_authority())
    assert restore["state"] == "restored_factory_state_after_fault"
    for window in WRITABLE_WINDOWS:
        assert adapter.media.capture_window(window.part).equals(
            prepare_capture[window.part])


def test_interrupted_restore_resumes_as_a_restore(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    execute_install_transaction(adapter, artifact, workspace, desk_authority(),
                                confirmed=True)
    with pytest.raises(PowerLoss):
        with _arm(adapter, power_loss_in_window=("p3", 1)):
            restore_factory_state(adapter, workspace, desk_authority())
    result = resume_install_transaction(adapter, workspace, desk_authority(),
                                        confirmed=True)
    assert result["state"] == "restored_factory_state_after_fault"
    assert result["mutations_performed"] == 2
    assert _mutation_count(adapter, ("discard_window", "p1")) == 2
    states = _journal_states(workspace)
    assert "resume_started" in states


def _minerfs_only_transaction(tmp_path: Path):
    adapter = build_stock_cv_unit()
    source = build_dcent_artifact()
    artifact = build_cv_install_artifact(
        model_key=source.model_key, board_targets=source.board_targets, subtype=source.subtype,
        payloads={"minerfs": source.payloads["minerfs"]}, expected_dcent_fingerprint=source.expected_dcent_fingerprint,
    )
    workspace = tmp_path / "cv-tx"
    authority = desk_authority()
    prepare_install_transaction(adapter, artifact, workspace, authority=authority)
    execute_install_transaction(adapter, artifact, workspace, authority, confirmed=True)
    return adapter, workspace, authority


def test_minerfs_only_restore_leaves_untouched_windows_alone(tmp_path: Path) -> None:
    adapter, workspace, authority = _minerfs_only_transaction(tmp_path)
    result = restore_factory_state(adapter, workspace, authority)
    assert result["mutations_performed"] == 1
    assert {part for _, part in adapter.mutations} == {"p3"}
    for window in CV1835_EMMC_WINDOWS:
        assert adapter.capture_window(window.part).equals(LbaSparseImage.load(workspace / "before" / window.part))
    previous = adapter.mutations.copy()
    assert restore_factory_state(adapter, workspace, authority)["mutations_performed"] == 0
    assert adapter.mutations == previous


def test_power_loss_after_recording_install_failure_resumes_restore(tmp_path: Path, monkeypatch) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    authority = desk_authority()
    append = Journal.append

    def interrupt_after_failure(journal, state, detail=None):
        append(journal, state, detail)
        if state == "attempt_failed":
            raise PowerLoss()

    with monkeypatch.context() as patch:
        patch.setattr(Journal, "append", interrupt_after_failure)
        with _arm(adapter, corrupt_after_write=("p3", 4, 0x7f)), pytest.raises(PowerLoss):
            execute_install_transaction(adapter, artifact, workspace, authority, confirmed=True)
    assert _journal_states(workspace)[-1] == "attempt_failed"
    result = resume_install_transaction(adapter, workspace, authority, confirmed=True)
    assert result["state"] == "restored_factory_state_after_fault"
    assert {part for _, part in adapter.mutations} == {"p1", "p3"}
    for window in WRITABLE_WINDOWS:
        assert adapter.capture_window(window.part).equals(LbaSparseImage.load(workspace / "before" / window.part))


def test_resume_recovers_a_legacy_unstaged_restore_already_started(tmp_path: Path) -> None:
    adapter, workspace, authority = _minerfs_only_transaction(tmp_path)
    journal = Journal(workspace)
    journal.append("restore_started")
    journal.append("restore_p1_write_started", {"window": "kernel"})
    adapter.discard_window("p1")
    result = resume_install_transaction(adapter, workspace, authority, confirmed=True)
    assert result["state"] == "restored_factory_state_after_fault"
    assert result["mutations_performed"] == 2
    assert {part for _, part in adapter.mutations} == {"p1", "p3"}
    for window in WRITABLE_WINDOWS:
        assert adapter.capture_window(window.part).equals(LbaSparseImage.load(workspace / "before" / window.part))


def test_explicit_restore_rechecks_the_gpt_before_any_mutation(tmp_path: Path) -> None:
    adapter, workspace, authority = _minerfs_only_transaction(tmp_path)
    rows = adapter.gpt_partitions()
    rows[2]["start_lba"] += 1
    adapter.media.repartition(rows)
    prior = adapter.mutations.copy()
    with pytest.raises(CvEmmcTransactionError, match="GPT"):
        restore_factory_state(adapter, workspace, authority)
    assert adapter.mutations == prior


# --------------------------------------------------------------------------
# 9. Boot confirmation gate
# --------------------------------------------------------------------------


def test_boot_confirmation_requires_the_expected_fingerprint(
        tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    execute_install_transaction(adapter, artifact, workspace, desk_authority(),
                                confirmed=True)
    wrong = confirm_dcent_boot(adapter, workspace,
                               observed_fingerprint="stock-cgminer-fp")
    assert wrong["state"] == "dcent_boot_not_confirmed"
    right = confirm_dcent_boot(
        adapter, workspace,
        observed_fingerprint=artifact.expected_dcent_fingerprint)
    assert right["state"] == "dcent_boot_observed"
    assert right["proof_ladder_state"] == "install_committed_observed"


def test_boot_confirmation_is_never_fabricated_from_a_reboot_alone(
        tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    execute_install_transaction(adapter, artifact, workspace, desk_authority(),
                                confirmed=True)
    adapter.reboot()  # operator reboots, but the fingerprint is never observed
    states = _journal_states(workspace)
    assert "dcent_boot_observed" not in states


def test_host_key_change_without_reboot_boundary_refuses(tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    with pytest.raises(PowerLoss):
        with _arm(adapter, power_loss_in_window=("p1", 2)):
            execute_install_transaction(adapter, artifact, workspace,
                                        desk_authority(), confirmed=True)
    adapter.host_key = "ssh-ed25519 ROTATED"
    with pytest.raises(CvEmmcTransactionError, match="host key"):
        resume_install_transaction(adapter, workspace, desk_authority(),
                                   confirmed=True)


def test_host_key_change_across_the_recorded_reboot_is_repinned(
        tmp_path: Path) -> None:
    adapter, artifact, workspace = fresh_transaction(tmp_path)
    execute_install_transaction(adapter, artifact, workspace, desk_authority(),
                                confirmed=True)
    adapter.host_key = "ssh-ed25519 REGENERATED"
    result = confirm_dcent_boot(
        adapter, workspace,
        observed_fingerprint=artifact.expected_dcent_fingerprint)
    assert result["state"] == "dcent_boot_observed"
    assert "host_key_repinned_after_recorded_reboot" in _journal_states(workspace)


# --------------------------------------------------------------------------
# 10. Held-corpus pins (skipped when the held bytes are absent)
# --------------------------------------------------------------------------


requires_held_corpus = pytest.mark.skipif(
    not HELD_BUNDLE_PATH.is_file(), reason="held CV recovery corpus absent")


@requires_held_corpus
def test_held_gpt_topology_equals_the_contract_windows() -> None:
    from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
        load_verified_cv1835_recovery_components,
    )

    _evidence, components = load_verified_cv1835_recovery_components(
        REPO_ROOT, evidence_id="cv-s19kpro-stock-sd2nand-components")
    import struct

    inner = components["gpt.img"][0x80:]
    entries_offset = 2 * 512
    observed = []
    for index in range(7):
        entry = inner[entries_offset + index * 128:
                      entries_offset + (index + 1) * 128]
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        name = entry[56:128].decode("utf-16le").split("\x00", 1)[0]
        observed.append((name, first_lba, last_lba - first_lba + 1))
    expected = [(w.name, w.start_lba, w.size_lbas)
                for w in CV1835_EMMC_WINDOWS]
    assert observed == expected


@requires_held_corpus
def test_held_cimg_destinations_equal_the_contract_map() -> None:
    from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
        load_verified_cv1835_recovery_components,
    )

    evidence, components = load_verified_cv1835_recovery_components(
        REPO_ROOT, evidence_id="cv-s19kpro-stock-sd2nand-components")
    contract = cv1835_artifact_contract()
    for member in evidence.cimg_members:
        if member.image_name == "gpt":
            assert member.destination_lba == 0  # forbidden region
            with pytest.raises(CvEmmcTransactionError, match="forbidden"):
                verify_cimg_framing(components["gpt.img"], member="gpt.img")
            continue
        assert member.destination_lba == contract.cimg_destination_lbas[
            member.member]
        # framing re-verification against the real held bytes
        verify_cimg_framing(components[member.member], member=member.member)


@requires_held_corpus
def test_held_stock_update_script_matches_the_contract_pin() -> None:
    script = REPO_ROOT / STOCK_UPDATE_SCRIPT_RELATIVE_PATH
    payload = script.read_bytes()
    assert hashlib.sha256(payload).hexdigest() == STOCK_UPDATE_SCRIPT_SHA256
    # exact stock write mapping the contract cites
    for token in (b"blkdiscard /dev/mmcblk0p1",
                  b"dd if=boot.emmc of=/dev/mmcblk0p1",
                  b"blkdiscard /dev/mmcblk0p4",
                  b"dd if=sig.bin of=/dev/mmcblk0p4",
                  b"blkdiscard /dev/mmcblk0p3",
                  b"dd if=minerfs.gz of=/dev/mmcblk0p3",
                  b"openssl dgst -sha256 -verify"):
        assert token in payload
    # the stock script never reads back and never backs up
    for forbidden in (b"dd if=/dev/mmcblk0p", b"cmp ", b"sha256sum"):
        assert forbidden not in payload


@requires_held_corpus
def test_held_gpt_payload_is_refused_as_a_dcENT_artifact_component() -> None:
    from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
        load_verified_cv1835_recovery_components,
    )

    _evidence, components = load_verified_cv1835_recovery_components(
        REPO_ROOT, evidence_id="cv-s19kpro-stock-sd2nand-components")
    with pytest.raises(CvEmmcTransactionError):
        build_cv_install_artifact(
            model_key="s19kpro", board_targets=["cv1835-s19kpro"],
            subtype="CVCtrl",
            payloads={"kernel": components["gpt.img"]},
            expected_dcent_fingerprint="fp",
        ).verified()


# --------------------------------------------------------------------------
# 11. Layer B reversible p3-only overlay lane (all 12 M1 selectors)
# --------------------------------------------------------------------------


def test_reversible_p3_overlay_supports_all_12_m1_selectors_and_refuses_boot_chain() -> None:
    assert len(M1_SELECTOR_BOARD_TARGETS) == 12
    assert REVERSIBLE_P3_OVERLAY_WRITABLE_WINDOWS == frozenset({"minerfs"})
    payload = b"DCENT-P3-OVERLAY" + b"\x00" * (SECTOR - 16)

    for selector in sorted(M1_SELECTOR_BOARD_TARGETS):
        artifact = build_reversible_p3_overlay_artifact(
            selector_target=selector,
            model_key="s19kpro" if "bhb56" in selector else "s19jpro",
            minerfs_payload=payload,
            expected_dcent_fingerprint=f"dcent-fp-{selector}",
        )
        assert set(artifact.payloads) == {"minerfs"}
        assert artifact.board_targets == frozenset({selector})
        expected_subtype = "CVCtrl_BHB56XXX" if "bhb56" in selector else "CVCtrl_BHB42XXX"
        assert artifact.subtype == expected_subtype

    # Legacy collapsed targets are strictly refused on the reversible p3 lane.
    for collapsed in ("cv1835-s19jpro", "cv1835-s19kpro", "cv1835-s19xp"):
        with pytest.raises(CvEmmcTransactionError, match="exact M1 selector"):
            build_reversible_p3_overlay_artifact(
                selector_target=collapsed,
                model_key="s19jpro",
                minerfs_payload=payload,
                expected_dcent_fingerprint="fp",
            )

    # Wrong controller subtype is strictly refused.
    with pytest.raises(CvEmmcTransactionError, match="does not match controller"):
        build_reversible_p3_overlay_artifact(
            selector_target="cv1835-s19jpro-bhb42601",
            model_key="s19jpro",
            minerfs_payload=payload,
            expected_dcent_fingerprint="fp",
            subtype="CVCtrl_BHB56XXX",
        )

    # Boot-chain windows (kernel/p1 boot.emmc, sig/p4) are strictly refused
    # even when bundled alongside minerfs.
    for bad_payloads in (
        {"kernel": payload},
        {"sig": payload},
        {"kernel": payload, "minerfs": payload},
        {"minerfs": payload, "sig": payload},
    ):
        mixed = build_cv_install_artifact(
            model_key="s19jpro",
            board_targets=("cv1835-s19jpro-bhb42601",),
            subtype="CVCtrl_BHB42XXX",
            payloads=bad_payloads,
            expected_dcent_fingerprint="fp",
        )
        with pytest.raises(CvEmmcTransactionError, match="permits ONLY p3/minerfs"):
            validate_reversible_p3_artifact(mixed)


@pytest.mark.parametrize(
    "selector,model_key,subtype",
    [
        ("cv1835-s19jpro-bhb42601", "s19jpro", "CVCtrl_BHB42XXX"),
        ("cv1835-s19jpro-nopic-bhb42603", "s19jpro", "CVCtrl_BHB42XXX"),
        ("cv1835-s19jpro-plus-nopic-bhb42612", "s19jpro", "CVCtrl_BHB42XXX"),
        ("cv1835-s19kpro-nopic-bhb56902", "s19kpro", "CVCtrl_BHB56XXX"),
        ("cv1835-s19xp-bhb56801", "s19xp", "CVCtrl_BHB56XXX"),
        ("cv1835-s19jxp-bhb56804", "s19jxp", "CVCtrl_BHB56XXX"),
    ],
)
def test_reversible_p3_overlay_round_trip_leaves_p1_p4_and_preserved_untouched(
    tmp_path: Path, selector: str, model_key: str, subtype: str
) -> None:
    adapter = build_stock_cv_unit(
        board_target=selector, model_key=model_key, subtype=subtype
    )
    before_snaps = {
        window.part: adapter.capture_window(window.part)
        for window in CV1835_EMMC_WINDOWS
    }
    payload = (b"DCENT-P3-OVERLAY-" + selector.encode("ascii")).ljust(SECTOR * 2, b"\x5a")
    artifact = build_reversible_p3_overlay_artifact(
        selector_target=selector,
        model_key=model_key,
        minerfs_payload=payload,
        expected_dcent_fingerprint=f"dcent-p3-{selector}",
    )
    matrix_path = write_matrix(tmp_path, promoted_matrix_dict(selector))
    authority = mint_cv_install_authority(matrix_path, selector)
    workspace = tmp_path / "tx"

    prepared = prepare_reversible_p3_overlay_transaction(
        adapter, artifact, workspace, authority=authority
    )
    assert prepared["lane"] == "reversible_p3_overlay"
    assert prepared["boot_chain_untouched"] is True
    assert prepared["p1_kernel_untouched"] is True
    assert prepared["p4_sig_untouched"] is True
    assert prepared["mutations_performed"] == 0

    executed = execute_reversible_p3_overlay_transaction(
        adapter, artifact, workspace, authority, confirmed=True
    )
    assert executed["state"] == "dcent_installed_boot_pending"
    assert executed["lane"] == "reversible_p3_overlay"
    assert executed["mutations_performed"] == 1
    assert {part for _, part in adapter.mutations} == {"p3"}
    # Every partition except p3 (including RSA-locked p1 kernel, p4 sig, p5/p6/p7) is byte-exact untouched.
    for part, snap in before_snaps.items():
        if part != "p3":
            assert adapter.capture_window(part).equals(snap), f"{part} unexpectedly mutated"
    assert not adapter.capture_window("p3").equals(before_snaps["p3"])

    # Full reversible rollback restores p3 byte-exact to its factory backup.
    restored = restore_factory_state(adapter, workspace, authority)
    assert restored["state"] == "restored_factory_state_after_fault"
    assert restored["mutations_performed"] == 1
    assert adapter.capture_window("p3").equals(before_snaps["p3"])
    assert {part for _, part in adapter.mutations} == {"p3"}


def test_reversible_p3_execute_refuses_tampered_workspace_with_p1_kernel(
    tmp_path: Path,
) -> None:
    selector = "cv1835-s19kpro-nopic-bhb56907"
    adapter = build_stock_cv_unit(
        board_target=selector, model_key="s19kpro", subtype="CVCtrl_BHB56XXX"
    )
    payload = b"P3-SAFE" + b"\x00" * (SECTOR - 7)
    # Prepare a multi-window workspace that includes kernel, then attempt to run
    # it via execute_reversible_p3_overlay_transaction: must refuse BEFORE write!
    mixed_artifact = build_cv_install_artifact(
        model_key="s19kpro",
        board_targets=(selector,),
        subtype="CVCtrl_BHB56XXX",
        payloads={"kernel": payload, "minerfs": payload},
        expected_dcent_fingerprint="fp",
    )
    p3_only = build_reversible_p3_overlay_artifact(
        selector_target=selector,
        model_key="s19kpro",
        minerfs_payload=payload,
        expected_dcent_fingerprint="fp",
    )
    matrix_path = write_matrix(tmp_path, promoted_matrix_dict(selector))
    authority = mint_cv_install_authority(matrix_path, selector)
    workspace = tmp_path / "tx"
    prepare_install_transaction(adapter, mixed_artifact, workspace, authority=authority)

    with pytest.raises(CvEmmcTransactionError, match="not p3-only"):
        execute_reversible_p3_overlay_transaction(
            adapter, p3_only, workspace, authority, confirmed=True
        )
    assert adapter.mutations == []
