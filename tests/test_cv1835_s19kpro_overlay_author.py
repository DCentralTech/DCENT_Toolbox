# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV1835 s19kpro overlay PACKAGE author — authoring + rehearsal tests.

Proves: the author→rehearse round-trip (compose → install-plan dry-run →
offline twin → SIG-span transparency → admission probe simulated clean),
the span-transparency law (positive + corrupted-span negative), the honest
refusals (absent/unattributable inputs name the gap; execution surfaces
name the promotion gate), and the typed manifest schema. The held-corpus
class runs only where the gitignored donor is present (skip-with-reason
otherwise — the worktree gap is disclosed, never papered over).
"""

from __future__ import annotations

import gzip
import hashlib
import json
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.core import cv_overlay_package as cop
from dcent_toolbox.core import cv1835_s19kpro_overlay_author as author
from dcent_toolbox.core.cv1835_overlay_admission import (
    ADMISSION_PROBE,
    CV1835_STOCK_P3_FIRST_MEMBER_BYTES,
    CV1835_STOCK_P3_REFERENCES,
    evaluate_cv1835_admission,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
HELD_DONOR = REPO_ROOT / author.HELD_STOCK_DONOR_REL


# --- fixtures ---------------------------------------------------------------


def _newc_entry(name: bytes, mode: int, body: bytes, inode: int) -> bytes:
    fields = (inode, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name) + 1, 0)
    record = bytearray(b"070701")
    record.extend(b"".join(f"{v:08x}".encode() for v in fields))
    record.extend(name + b"\0")
    record.extend(b"\0" * (-len(record) % 4))
    record.extend(body)
    record.extend(b"\0" * (-len(record) % 4))
    return bytes(record)


def _synthetic_stock(*, init_body: bytes = b"#!/bin/sh\nstock-init\n") -> bytes:
    """A synthetic stock p3 image: exactly one gzip'd newc member, no tail
    (the held capture shape — the CIMG payload IS the first member)."""
    archive = bytearray()
    archive.extend(_newc_entry(b"init", 0o100755, init_body, 1))
    archive.extend(_newc_entry(b"etc", 0o040755, b"", 2))
    archive.extend(_newc_entry(b"TRAILER!!!", 0, b"", 3))
    archive.extend(b"\0" * (-len(archive) % 512))
    return gzip.compress(bytes(archive), compresslevel=9, mtime=0)


def _first_member_end(image: bytes) -> int:
    import zlib

    decoder = zlib.decompressobj(31)
    decoder.decompress(image)
    assert decoder.eof
    return len(image) - len(decoder.unused_data)


def _overrides(stock: bytes) -> tuple[dict[str, str], dict[str, int]]:
    """Re-pin the s19kpro row's OWN entry (sha + exact length together) to
    the synthetic fixture — the evaluator-precedent override semantics."""
    end = _first_member_end(stock)
    return (
        {author.S19KPRO_BOARD_TARGET: hashlib.sha256(stock[:end]).hexdigest()},
        {author.S19KPRO_BOARD_TARGET: end},
    )


def _payload_dir(tmp_path: Path) -> Path:
    payload = tmp_path / "payload"
    (payload / "etc" / "dcentos").mkdir(parents=True, exist_ok=True)
    (payload / "etc" / "dcentos" / "board_target").write_text(
        author.S19KPRO_BOARD_TARGET + "\n", encoding="utf-8"
    )
    (payload / "etc" / "init.d").mkdir(parents=True, exist_ok=True)
    (payload / "etc" / "init.d" / "S82dcentrald").write_text(
        "#!/bin/sh\n# DCENT service (fixture)\n", encoding="utf-8"
    )
    return payload


def _compose(tmp_path: Path, stock: bytes | None = None):
    stock = _synthetic_stock() if stock is None else stock
    refs, lengths = _overrides(stock)
    package = author.compose_cv1835_s19kpro_overlay_package(
        stock,
        _payload_dir(tmp_path),
        tmp_path / "dcent-cv-overlay-s19kpro-0.1.0.tar.gz",
        version="0.1.0",
        stock_p3_references=refs,
        stock_p3_first_member_lengths=lengths,
    )
    return package


def _read_member(path: Path, name: str) -> bytes:
    with tarfile.open(path, "r:gz") as tar:
        return tar.extractfile(name).read()


# --- the author→rehearse round-trip -----------------------------------------


def test_compose_builds_the_typed_package(tmp_path):
    package = _compose(tmp_path)
    assert package.path.is_file()
    assert package.members == (
        author.RUNTIME_PACKAGE_MEMBER,
        author.STARTUP_MEMBER_NAME,
        author.PACKAGE_MANIFEST_NAME,
    )
    with tarfile.open(package.path, "r:gz") as tar:
        assert sorted(m.name for m in tar.getmembers()) == sorted(package.members)
    # The manifest member in the tar IS the typed manifest (round-trip).
    blob = _read_member(package.path, author.PACKAGE_MANIFEST_NAME)
    assert json.loads(blob) == dict(package.manifest)


def test_round_trip_author_to_rehearsal_passes_every_gate(tmp_path):
    package = _compose(tmp_path)
    report = author.rehearse_cv1835_s19kpro_overlay_authoring(package)
    assert report["schema"] == "dcentos.cv1835-overlay-authoring-rehearsal.v1"
    assert report["rehearsal_passed"] is True
    assert report["device_contact"] == "none"
    assert report["device_writes"] == 0
    assert report["authorizes_execution"] is False
    # (1) the install-plan dry-run welds and stays denied
    dry = report["install_plan_dry_run"]
    assert dry["plan_board"] is True
    assert dry["stock_image_sha256_matches"] is True
    assert dry["merged_image_sha256_matches"] is True
    assert dry["startup_entry_is_s78dcentos"] is True
    assert dry["authorizes_execution"] is False
    assert dry["authorizes_device_write"] is False
    # (2) the offline twin ran the plan end-to-end
    twin = report["offline_twin"]
    assert twin["install_completed"] is True
    assert twin["merged_landed"] is True
    assert twin["startup_entry_present_in_written"] is True
    assert twin["revert_completed"] is True
    # (3) the SIG-span transparency law held
    span = report["sig_span_transparency"]
    assert span["transparent"] is True
    assert span["verify_span_sha256"] == package.stock_first_member_sha256
    # (4) the admission probe contract simulated clean
    probe = report["admission_probe_simulated"]
    assert probe["verdict_kind"] in ("admit", "test-pinned-skipped")  # ADV-S21-06
    assert probe["simulated"] is True


def test_rehearsal_report_names_the_bench_tier_honestly(tmp_path):
    package = _compose(tmp_path)
    report = author.rehearse_cv1835_s19kpro_overlay_authoring(package)
    # The span law is desk-tier (R5) and the probe simulation is desk-tier;
    # neither may silently claim bench evidence.
    assert "bench" in report["sig_span_transparency"]["tier"]
    assert "desk simulation" in report["admission_probe_simulated"]["tier"]


# --- the SIG-span transparency law ------------------------------------------


def test_span_transparency_holds_through_the_appended_overlay(tmp_path):
    package = _compose(tmp_path)
    geometry = package.manifest["appended_span_geometry"]
    merged = package._merged_image
    verdict = author.evaluate_sig_span_transparency(
        merged,
        first_member_bytes=geometry["stock_first_member_bytes"],
        first_member_sha256=package.stock_first_member_sha256,
    )
    assert verdict["transparent"] is True
    assert verdict["overlay_bytes_beyond_span"] > 0


def test_span_transparency_survives_bytes_beyond_the_span_only():
    # Appending MORE bytes beyond the span (padding/erase fill) cannot
    # change the span digest — only span content can. The law is exactly
    # why the overlay route is verify-transparent.
    stock = _synthetic_stock()
    end = _first_member_end(stock)
    reference = hashlib.sha256(stock[:end]).hexdigest()
    padded = stock + b"\xff" * 4096
    verdict = author.evaluate_sig_span_transparency(
        padded, first_member_bytes=end, first_member_sha256=reference
    )
    assert verdict["transparent"] is True


def test_span_transparency_fails_when_the_span_is_touched():
    stock = _synthetic_stock()
    end = _first_member_end(stock)
    reference = hashlib.sha256(stock[:end]).hexdigest()
    corrupted = bytearray(stock)
    corrupted[10] ^= 0xFF  # INSIDE the SIG-record span
    verdict = author.evaluate_sig_span_transparency(
        bytes(corrupted), first_member_bytes=end, first_member_sha256=reference
    )
    assert verdict["transparent"] is False
    assert any("digest chain" in reason for reason in verdict["reasons"])


def test_span_transparency_fails_when_the_image_is_shorter_than_the_span():
    stock = _synthetic_stock()
    end = _first_member_end(stock)
    reference = hashlib.sha256(stock[:end]).hexdigest()
    verdict = author.evaluate_sig_span_transparency(
        stock[:-4], first_member_bytes=end, first_member_sha256=reference
    )
    assert verdict["transparent"] is False
    assert any("shorter than the SIG-record span" in r for r in verdict["reasons"])


# --- the honest refusals -----------------------------------------------------


def test_absent_stock_input_refuses_naming_the_gap(tmp_path):
    for absent in (b"", None):
        with pytest.raises(author.HeldInputAbsentError, match="stock p3 image bytes"):
            author.compose_cv1835_s19kpro_overlay_package(
                absent,
                _payload_dir(tmp_path),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references={author.S19KPRO_BOARD_TARGET: "0" * 64},
                stock_p3_first_member_lengths={author.S19KPRO_BOARD_TARGET: 1},
            )


def test_unattributable_stock_refuses_never_a_cross_model_stand_in(tmp_path):
    # A DIFFERENT first member (another build/model's rootfs): the weld
    # must refuse — an unattributable p3 is not writable. (Zero padding
    # beyond an identical member stays attributable — the padding-tail
    # law, covered by the compose tests.)
    other_stock = _synthetic_stock(init_body=b"#!/bin/sh\nother-era\n")
    refs, lengths = _overrides(_synthetic_stock())  # the REGISTERED-shaped row
    with pytest.raises(author.Cv1835AuthorError, match="unattributable p3"):
        author.compose_cv1835_s19kpro_overlay_package(
            other_stock,
            _payload_dir(tmp_path),
            tmp_path / "x.tar.gz",
            version="0",
            stock_p3_references=refs,
            stock_p3_first_member_lengths=lengths,
        )


def test_registered_length_drift_refuses(tmp_path):
    stock = _synthetic_stock()
    end = _first_member_end(stock)
    refs = {author.S19KPRO_BOARD_TARGET: hashlib.sha256(stock[:end]).hexdigest()}
    with pytest.raises(author.Cv1835AuthorError, match="registered admission reference"):
        author.compose_cv1835_s19kpro_overlay_package(
            stock,
            _payload_dir(tmp_path),
            tmp_path / "x.tar.gz",
            version="0",
            stock_p3_references=refs,
            # the length row stays at the REAL registered value: the sha
            # matches but the span length drifts — the L pin must refuse.
            stock_p3_first_member_lengths=None,
        )


def test_nonpadding_tail_refuses_virgin_capture_required(tmp_path):
    stock = _synthetic_stock() + b"\x55" * 8  # a NONPADDING suffix
    refs, lengths = _overrides(stock)
    with pytest.raises(author.Cv1835AuthorError, match="NONPADDING suffix"):
        author.compose_cv1835_s19kpro_overlay_package(
            stock,
            _payload_dir(tmp_path),
            tmp_path / "x.tar.gz",
            version="0",
            stock_p3_references=refs,
            stock_p3_first_member_lengths=lengths,
        )


def test_missing_payload_export_refuses_naming_the_gap(tmp_path):
    stock = _synthetic_stock()
    refs, lengths = _overrides(stock)
    with pytest.raises(author.HeldInputAbsentError, match="rootfs-overlay export"):
        author.compose_cv1835_s19kpro_overlay_package(
            stock,
            tmp_path / "not-there",
            tmp_path / "x.tar.gz",
            version="0",
            stock_p3_references=refs,
            stock_p3_first_member_lengths=lengths,
        )


def test_wrong_board_payload_refuses(tmp_path):
    stock = _synthetic_stock()
    refs, lengths = _overrides(stock)
    payload = _payload_dir(tmp_path)
    (payload / "etc" / "dcentos" / "board_target").write_text(
        "am3-s19jproplus\n", encoding="utf-8"
    )
    with pytest.raises(cop.PayloadContractError):
        author.compose_cv1835_s19kpro_overlay_package(
            stock,
            payload,
            tmp_path / "x.tar.gz",
            version="0",
            stock_p3_references=refs,
            stock_p3_first_member_lengths=lengths,
        )


@pytest.mark.parametrize(
    "surface",
    [author.stage_package_to_device, author.apply_startup_member_to_device],
)
def test_execution_surfaces_refuse_with_the_gate_named(surface):
    with pytest.raises(author.AuthoringExecutionDeniedError) as exc:
        surface()
    message = str(exc.value)
    assert "promotion gate" in message
    assert "CV1835_STATUS" in message
    assert "6822c0fb1" in message


def test_held_loader_absent_refuses_naming_the_gap(tmp_path):
    with pytest.raises(author.HeldInputAbsentError, match="gitignored corpus input"):
        author.held_s19kpro_stock_p3_image(tmp_path)


def test_held_loader_sha_mismatch_refuses(tmp_path):
    fake = tmp_path / author.HELD_STOCK_DONOR_REL
    fake.parent.mkdir(parents=True)
    fake.write_bytes(b"not the donor")
    with pytest.raises(author.Cv1835AuthorError, match="corpus changed under the pin"):
        author.held_s19kpro_stock_p3_image(tmp_path)


# --- the typed manifest schema ------------------------------------------------


class TestManifestSchema:
    def test_the_typed_manifest_carries_the_charter_fields(self, tmp_path):
        package = _compose(tmp_path)
        manifest = package.manifest
        assert manifest["schema"] == "dcentos.cv1835-overlay-package.v1"
        assert manifest["board_target"] == "cv1835-s19kpro"
        assert manifest["install_mode"] == "authoring_denied"
        assert manifest["persistent_route"] == "p3-append-s78"
        assert manifest["package_kind"] == "cv1835-persistent-overlay-authoring"

    def test_the_admission_weld_block(self, tmp_path):
        package = _compose(tmp_path)
        weld = package.manifest["admission_weld"]
        assert weld["module"] == "dcent_toolbox.core.cv1835_overlay_admission"
        assert weld["board_target"] == "cv1835-s19kpro"
        assert weld["verified_at_compose"] == (
            CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
            == package.stock_first_member_sha256
        )
        # The weld's sha/length are exactly what compose verified.
        geometry = package.manifest["appended_span_geometry"]
        assert weld["stock_p3_first_member_sha256"] == package.stock_first_member_sha256
        assert weld["stock_p3_first_member_bytes"] == geometry["stock_first_member_bytes"]
        assert weld["compile_time_line2"] == author.S19KPRO_COMPILE_TIME_LINE2
        donor = weld["held_stock_donor"]
        assert donor["sha256"] == author.HELD_STOCK_DONOR_SHA256
        assert donor["path"] == author.HELD_STOCK_DONOR_REL
        assert donor["container"].startswith("CIMG-v1")

    def test_the_appended_span_geometry_block(self, tmp_path):
        package = _compose(tmp_path)
        geometry = package.manifest["appended_span_geometry"]
        stock = package._stock_image
        merged = package._merged_image
        first_end = geometry["stock_first_member_bytes"]
        assert first_end == _first_member_end(stock)
        assert geometry["append_offset"] == (first_end + 3) & ~3
        assert geometry["alignment_padding_bytes"] == (
            geometry["append_offset"] - first_end
        )
        assert geometry["startup_entry"] == "etc/init.d/S78dcentos"
        assert geometry["startup_entry_mode"] == 0o755
        assert geometry["terminator_hex"] == "ff"
        assert geometry["first_member_preserved_exactly"] is True
        assert merged[:first_end] == stock[:first_end]  # the law itself
        assert merged[-1:] == b"\xff"
        assert geometry["merged_image_bytes"] == len(merged)
        assert geometry["merged_image_sha256"] == hashlib.sha256(merged).hexdigest()
        assert geometry["partition_capacity_bytes"] == 32 * 1024 * 1024
        assert "SIG" in geometry["span_law"]

    def test_every_input_is_sha256_pinned(self, tmp_path):
        package = _compose(tmp_path)
        inputs = {entry["name"]: entry for entry in package.manifest["inputs"]}
        assert set(inputs) == {"stock_p3_image", "runtime_payload_export"}
        stock_pin = inputs["stock_p3_image"]
        assert stock_pin["sha256"] == hashlib.sha256(package._stock_image).hexdigest()
        assert stock_pin["pin"]["donor_tar_sha256"] == author.HELD_STOCK_DONOR_SHA256
        runtime_pin = inputs["runtime_payload_export"]
        assert runtime_pin["board_target"] == "cv1835-s19kpro"
        assert runtime_pin["payload_sha256"] == package.runtime_manifest["payload_sha256"]

    def test_the_execution_block_is_fail_closed(self, tmp_path):
        package = _compose(tmp_path)
        execution = package.manifest["execution"]
        assert execution["authorizes_execution"] is False
        assert execution["authorizes_device_write"] is False
        assert execution["device_write_performed"] is False
        assert execution["hardware_boot_or_mining_qualified"] is False
        assert "promotion gate" in execution["install_denied_reason"]
        # The startup-member manifest carries the same stamps.
        assert package.startup_manifest["authorizes_execution"] is False
        assert package.startup_manifest["authorizes_native_installation"] is False

    def test_the_startup_member_welds_to_the_runtime_package(self, tmp_path):
        # The S78 entry's required staged entry IS the boot script this
        # package ships — the package is coherent end to end.
        package = _compose(tmp_path)
        assert (
            package.startup_manifest["required_staged_entry_sha256"]
            == package.runtime_manifest["boot_script_sha256"]
        )
        assert package.startup_manifest["required_staged_entry"] == cop.ENTRY_SCRIPT
        assert package.startup_manifest["required_stage_root"] == cop.STAGE_ROOT

    def test_the_weld_source_is_the_registered_admission_row(self):
        # Without overrides the compose weld reads the REGISTERED row —
        # pinned here so the author can never drift from the registry.
        from dcent_toolbox.core.cv1835_s19kpro_overlay_author import (
            _s19kpro_admission_reference,
        )

        reference, length = _s19kpro_admission_reference(None, None)
        assert reference == CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
        assert length == CV1835_STOCK_P3_FIRST_MEMBER_BYTES["cv1835-s19kpro"]


# --- the admission probe contract simulation ---------------------------------


def test_simulated_clean_unit_covers_every_probe_key_and_admits(tmp_path):
    package = _compose(tmp_path)
    observations = author.simulated_clean_unit_observations(
        stock_first_member_sha256=package.stock_first_member_sha256
    )
    # Probe-contract completeness: every ADMISSION_PROBE key is simulated.
    assert {name for name, _ in ADMISSION_PROBE} == set(observations)
    # Admit under the package's own weld (the registered row for a
    # held-corpus composition — the same evaluation the rehearsal runs).
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro",
        observations,
        stock_p3_references={
            "cv1835-s19kpro": package.stock_first_member_sha256
        },
    )
    assert verdict.admitted
    assert verdict.reasons == ()


def test_simulated_probe_uses_the_registered_model_discriminator():
    # The line-2 discriminator must be the REGISTERED row's string (the
    # same build as the pinned reference), never a free-text guess.
    from dcent_toolbox.core.cv1835_overlay_admission import _COMPILE_TIME_MODELS

    assert (
        _COMPILE_TIME_MODELS[author.S19KPRO_COMPILE_TIME_LINE2]
        == "cv1835-s19kpro"
    )


# --- the VNish production comparison ------------------------------------------


def test_vnish_production_comparison_pins_the_held_shape_and_names_the_gaps():
    comparison = author.vnish_production_comparison()
    production = comparison["production_reference"]
    assert production["sha256"] == author.HELD_COMPARISON_PACKAGE_SHA256
    assert production["members"] == 17
    assert "runme.sh + runme.sh.sig" in production["structure"]
    assert "scripts/cv_utils + .sig" in production["structure"]
    assert "13" in production["persistence"]
    # Our tier's gaps are named as promotion-gate items, not hidden.
    gaps = " ".join(comparison["gaps_until_production"])
    assert "release signatures" in gaps
    assert "on-device executor" in gaps
    assert "bench tier" in gaps
    assert comparison["authoring_package"]["members"] == 3
    assert "authoring_denied" in str(comparison["authoring_package"]["structure"])
    assert "no VNish byte" in comparison["clean_room"]


def test_the_vnish_comparison_sha_is_pinned_from_held_bytes():
    # The comparison target's sha must stay welded to the donor-RE pin.
    assert author.HELD_COMPARISON_PACKAGE_SHA256.startswith("539af22e")


# --- the cv_overlay_package additive extension ---------------------------------


def test_runtime_package_manifest_gained_the_additive_route_fields(tmp_path):
    package = _compose(tmp_path)
    runtime = package.runtime_manifest
    assert runtime["persistent_route"] == "p3-append-s78"
    assert "vnish" in runtime["incumbent_scan_policy"]
    assert "REFUSED" in runtime["incumbent_scan_policy"]
    # The frozen contract fields are unchanged.
    assert runtime["persistence_model"] == cop.PERSISTENCE_MODEL
    assert runtime["stage_root"] == "/nvdata/dcentos"


def test_startup_manifest_gained_the_additive_route_fields(tmp_path):
    package = _compose(tmp_path)
    startup = package.startup_manifest
    assert startup["persistent_route"] == "p3-append-s78"
    assert "cv1835_overlay_admission" in startup["admission_reference_law"]
    assert "unattributable" in startup["admission_reference_law"]


@pytest.mark.parametrize(
    "marker",
    [b"boser --help", b"braiins tools", b"atlas@anthill.farm"],
)
def test_extended_foreign_markers_reject_the_payload(tmp_path, marker):
    payload = _payload_dir(tmp_path)
    (payload / "etc" / "stray.txt").write_bytes(b"clean\n" + marker + b"\n")
    with pytest.raises(cop.ForeignPayloadError):
        cop.build_cv_overlay_package(
            payload, tmp_path / "x.tar.gz", version="0", board_target="cv1835-s19kpro"
        )


# --- the held ground-truth class (skip-with-reason where the corpus is absent) ---

HELD_REASON = (
    "held s19kpro stock donor absent — the gitignored corpus does not "
    "ride worktrees; run where the corpus is held (main workspace) or "
    "capture bench bytes (the gap is named, never synthesized)"
)


@pytest.mark.skipif(not HELD_DONOR.is_file(), reason=HELD_REASON)
class TestHeldGroundTruth:
    def test_the_held_donor_loads_with_every_pin_verified(self):
        image = author.held_s19kpro_stock_p3_image(REPO_ROOT)
        end = _first_member_end(image)
        # The registered reference + length ARE the held bytes (the weld
        # closes against the real donor, not just the synthetic fixture).
        assert end == CV1835_STOCK_P3_FIRST_MEMBER_BYTES["cv1835-s19kpro"]
        assert hashlib.sha256(image[:end]).hexdigest() == (
            CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
        )

    def test_ground_truth_round_trip_on_real_held_bytes(self, tmp_path):
        image = author.held_s19kpro_stock_p3_image(REPO_ROOT)
        # No overrides: the REAL registered rows admit the REAL bytes.
        package = author.compose_cv1835_s19kpro_overlay_package(
            image,
            _payload_dir(tmp_path),
            tmp_path / "dcent-cv-overlay-s19kpro-held.tar.gz",
            version="0.1.0",
        )
        assert package.manifest["admission_weld"]["stock_p3_first_member_sha256"] == (
            CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
        )
        report = author.rehearse_cv1835_s19kpro_overlay_authoring(package)
        assert report["rehearsal_passed"] is True
        assert report["sig_span_transparency"]["verify_span_sha256"] == (
            CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
        )
