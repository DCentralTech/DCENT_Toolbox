# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CV1835 overlay author core — the five generalized rails' tests.

The s19kpro shapes replicated per rail (s19jpro, s19xp, t21,
u3s19xpplush, s21plus-hydro): the author→rehearse round-trip (compose →
install-plan dry-run → offline twin → SIG-span transparency → admission
probe simulated clean), the span law (positive + corrupted-span
negative), the honest refusals (absent/unattributable inputs name the
gap; execution surfaces name the promotion gate; the u3s19xph
no-stock-artifact rail refuses with its named routes), the typed
manifest schema, and the donor-table registration welds. The synthetic
donor-chain class proves the two NEW held-loader chains (single-BMU and
merge-BMU→CVCtrl) corpus-independently; the held ground-truth class runs
only where each gitignored donor is present (skip-with-reason otherwise
— the worktree gap is disclosed, never papered over).
"""

from __future__ import annotations

import gzip
import hashlib
import struct
from dataclasses import replace
from pathlib import Path

import pytest

from dcent_toolbox.core import cv1835_overlay_author as core
from dcent_toolbox.core import cv_overlay_package as cop
from dcent_toolbox.core.cv1835_overlay_admission import (
    _COMPILE_TIME_MODELS,
    ADMISSION_PROBE,
    CV1835_STOCK_P3_FIRST_MEMBER_BYTES,
    CV1835_STOCK_P3_REFERENCES,
    evaluate_cv1835_admission,
)
from dcent_toolbox.core.cv1835_overlay_install import CV1835_INSTALL_TARGETS

REPO_ROOT = Path(__file__).resolve().parents[3]

# The five generalized rails (s19kpro's contract is pinned by its own
# landed suite and is NOT re-driven here except through the shared table).
RAILS = (
    "cv1835-s19jpro",
    "cv1835-s19xp",
    "cv1835-t21",
    "cv1835-u3s19xpplush",
    "cv1835-s21plus-hydro",
)

HELD_REASON = (
    "the rail's held stock donor is absent — the gitignored corpus does "
    "not ride worktrees; run where the corpus is held (main workspace) "
    "or capture bench bytes (the gap is named, never synthesized)"
)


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
    (the held capture shape — the BOOT component / CIMG payload IS the
    first member)."""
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


def _overrides(rail: str, stock: bytes) -> tuple[dict[str, str], dict[str, int]]:
    """Re-pin the rail's OWN row (sha + exact length together) to the
    synthetic fixture — the evaluator-precedent override semantics."""
    end = _first_member_end(stock)
    return (
        {rail: hashlib.sha256(stock[:end]).hexdigest()},
        {rail: end},
    )


def _payload_dir(tmp_path: Path, rail: str) -> Path:
    payload = tmp_path / f"payload-{rail}"
    (payload / "etc" / "dcentos").mkdir(parents=True, exist_ok=True)
    (payload / "etc" / "dcentos" / "board_target").write_text(
        rail + "\n", encoding="utf-8"
    )
    (payload / "etc" / "init.d").mkdir(parents=True, exist_ok=True)
    (payload / "etc" / "init.d" / "S82dcentrald").write_text(
        "#!/bin/sh\n# DCENT service (fixture)\n", encoding="utf-8"
    )
    return payload


def _compose(tmp_path: Path, rail: str, stock: bytes | None = None):
    stock = _synthetic_stock() if stock is None else stock
    refs, lengths = _overrides(rail, stock)
    return core.compose_overlay_package(
        rail,
        stock,
        _payload_dir(tmp_path, rail),
        tmp_path / f"dcent-cv-overlay-{rail}-0.1.0.tar.gz",
        version="0.1.0",
        stock_p3_references=refs,
        stock_p3_first_member_lengths=lengths,
    )


# --- the donor descriptor table's registration welds -------------------------


class TestDonorTableWelds:
    def test_every_registered_reference_rail_has_a_donor_row(self):
        # The six registered admission rails == the six donor rows — no
        # rail authors against a donor it does not hold, and no donor row
        # exists without its registered admission reference.
        assert set(core.CV1835_STOCK_DONORS) == set(CV1835_STOCK_P3_REFERENCES)
        assert set(core.CV1835_STOCK_DONORS) == set(
            CV1835_STOCK_P3_FIRST_MEMBER_BYTES
        )

    @pytest.mark.parametrize("rail", RAILS)
    def test_each_rail_is_an_authoring_admitted_install_target(self, rail):
        facts = CV1835_INSTALL_TARGETS[rail]
        assert facts.board_target == rail
        assert facts.authoring_admitted

    @pytest.mark.parametrize("rail", RAILS)
    def test_the_line2_discriminator_is_the_registered_row(self, rail):
        # The donor row's compile_time line 2 maps to exactly this rail
        # under the admission module's registered discriminator — never a
        # free-text guess.
        donor = core.CV1835_STOCK_DONORS[rail]
        assert _COMPILE_TIME_MODELS[donor.compile_time_line2] == rail

    @pytest.mark.parametrize("rail", RAILS)
    def test_the_donor_row_is_kind_coherent(self, rail):
        donor = core.CV1835_STOCK_DONORS[rail]
        assert donor.board_target == rail
        assert donor.donor_kind in (
            core.DONOR_KIND_SD2NAND_TAR_CIMG,
            core.DONOR_KIND_SINGLE_BMU,
            core.DONOR_KIND_MERGE_BMU_CVCTRL,
        )
        assert len(donor.donor_sha256) == 64
        assert donor.era_note  # the era law is always recorded
        if donor.donor_kind == core.DONOR_KIND_SD2NAND_TAR_CIMG:
            assert donor.tar_member
        if donor.donor_kind == core.DONOR_KIND_MERGE_BMU_CVCTRL:
            assert donor.cvctrl_variant

    def test_the_s19kpro_row_survives_the_generalization(self):
        # The landed rail's donor pins are the landed constants (the
        # façade re-exports them from the table — nothing may drift).
        from dcent_toolbox.core import cv1835_s19kpro_overlay_author as legacy

        donor = core.CV1835_STOCK_DONORS["cv1835-s19kpro"]
        assert donor.donor_rel == legacy.HELD_STOCK_DONOR_REL
        assert donor.donor_sha256 == legacy.HELD_STOCK_DONOR_SHA256
        assert donor.tar_member == legacy.HELD_STOCK_MEMBER_NAME
        assert donor.corroborating_rel == legacy.HELD_STOCK_DONOR_CORROBORATING_REL


# --- the author→rehearse round-trip, per rail ---------------------------------


@pytest.mark.parametrize("rail", RAILS)
class TestRoundTrip:
    def test_compose_builds_the_typed_package(self, tmp_path, rail):
        package = _compose(tmp_path, rail)
        assert package.board_target == rail
        assert package.path.is_file()
        assert package.members == (
            core.RUNTIME_PACKAGE_MEMBER,
            core.STARTUP_MEMBER_NAME,
            core.PACKAGE_MANIFEST_NAME,
        )
        import json
        import tarfile

        with tarfile.open(package.path, "r:gz") as tar:
            assert sorted(m.name for m in tar.getmembers()) == sorted(
                package.members
            )
            blob = tar.extractfile(core.PACKAGE_MANIFEST_NAME).read()
        assert json.loads(blob) == dict(package.manifest)
        assert package.manifest["name"] == (
            "dcent-cv-overlay-" + rail.removeprefix("cv1835-")
        )

    def test_round_trip_author_to_rehearsal_passes_every_gate(self, tmp_path, rail):
        package = _compose(tmp_path, rail)
        report = core.rehearse_overlay_authoring(package)
        assert report["schema"] == "dcentos.cv1835-overlay-authoring-rehearsal.v1"
        assert report["board_target"] == rail
        assert report["rehearsal_passed"] is True
        assert report["device_contact"] == "none"
        assert report["device_writes"] == 0
        assert report["authorizes_execution"] is False
        dry = report["install_plan_dry_run"]
        assert dry["plan_board"] is True
        assert dry["stock_image_sha256_matches"] is True
        assert dry["merged_image_sha256_matches"] is True
        assert dry["startup_entry_is_s78dcentos"] is True
        assert dry["authorizes_execution"] is False
        assert dry["authorizes_device_write"] is False
        twin = report["offline_twin"]
        assert twin["install_completed"] is True
        assert twin["merged_landed"] is True
        assert twin["startup_entry_present_in_written"] is True
        assert twin["revert_completed"] is True
        span = report["sig_span_transparency"]
        assert span["transparent"] is True
        assert span["verify_span_sha256"] == package.stock_first_member_sha256
        probe = report["admission_probe_simulated"]
        assert probe["verdict_kind"] in ("admit", "test-pinned-skipped")  # ADV-S21-06: synthetic donors are test-pinned
        assert probe["simulated"] is True

    def test_rehearsal_report_names_the_bench_tier_honestly(self, tmp_path, rail):
        report = core.rehearse_overlay_authoring(_compose(tmp_path, rail))
        assert "bench" in report["sig_span_transparency"]["tier"]
        assert "desk simulation" in report["admission_probe_simulated"]["tier"]

    # --- the sha weld + span transparency law --------------------------------

    def test_span_transparency_holds_through_the_appended_overlay(
        self, tmp_path, rail
    ):
        package = _compose(tmp_path, rail)
        geometry = package.manifest["appended_span_geometry"]
        merged = package._merged_image
        verdict = core.evaluate_sig_span_transparency(
            merged,
            first_member_bytes=geometry["stock_first_member_bytes"],
            first_member_sha256=package.stock_first_member_sha256,
        )
        assert verdict["transparent"] is True
        assert verdict["overlay_bytes_beyond_span"] > 0

    def test_span_transparency_fails_when_the_span_is_touched(self, rail):
        stock = _synthetic_stock()
        end = _first_member_end(stock)
        reference = hashlib.sha256(stock[:end]).hexdigest()
        corrupted = bytearray(stock)
        corrupted[10] ^= 0xFF  # INSIDE the SIG-record span
        verdict = core.evaluate_sig_span_transparency(
            bytes(corrupted), first_member_bytes=end, first_member_sha256=reference
        )
        assert verdict["transparent"] is False
        assert any("digest chain" in r for r in verdict["reasons"])

    # --- the typed manifest schema -------------------------------------------

    def test_the_admission_weld_block(self, tmp_path, rail):
        package = _compose(tmp_path, rail)
        weld = package.manifest["admission_weld"]
        donor_row = core.CV1835_STOCK_DONORS[rail]
        assert weld["board_target"] == rail
        # ADV-S21-06: the claim is earned ONLY against the registered row —
        # a synthetic (test-pinned) donor marks itself False honestly.
        assert weld["verified_at_compose"] == (
            core.CV1835_STOCK_P3_REFERENCES[rail]
            == package.stock_first_member_sha256
        )
        assert weld["compile_time_line2"] == donor_row.compile_time_line2
        donor = weld["held_stock_donor"]
        assert donor["path"] == donor_row.donor_rel
        assert donor["sha256"] == donor_row.donor_sha256
        assert donor["corroborating_copy"] == donor_row.corroborating_rel
        assert donor["era"] == donor_row.era_note
        geometry = package.manifest["appended_span_geometry"]
        assert weld["stock_p3_first_member_sha256"] == (
            package.stock_first_member_sha256
        )
        assert weld["stock_p3_first_member_bytes"] == (
            geometry["stock_first_member_bytes"]
        )

    def test_the_execution_block_is_fail_closed(self, tmp_path, rail):
        package = _compose(tmp_path, rail)
        execution = package.manifest["execution"]
        assert execution["authorizes_execution"] is False
        assert execution["authorizes_device_write"] is False
        assert execution["device_write_performed"] is False
        assert execution["hardware_boot_or_mining_qualified"] is False
        assert "promotion gate" in execution["install_denied_reason"]
        assert package.startup_manifest["authorizes_execution"] is False
        assert package.startup_manifest["authorizes_native_installation"] is False

    def test_the_startup_member_welds_to_the_runtime_package(self, tmp_path, rail):
        package = _compose(tmp_path, rail)
        assert (
            package.startup_manifest["required_staged_entry_sha256"]
            == package.runtime_manifest["boot_script_sha256"]
        )
        assert package.startup_manifest["required_staged_entry"] == cop.ENTRY_SCRIPT

    def test_simulated_clean_unit_admits_with_the_registered_discriminator(
        self, tmp_path, rail
    ):
        package = _compose(tmp_path, rail)
        observations = core.simulated_clean_unit_observations(
            rail, stock_first_member_sha256=package.stock_first_member_sha256
        )
        assert {name for name, _ in ADMISSION_PROBE} == set(observations)
        verdict = evaluate_cv1835_admission(
            rail,
            observations,
            stock_p3_references={rail: package.stock_first_member_sha256},
        )
        assert verdict.admitted
        assert verdict.reasons == ()


# --- the honest refusals ------------------------------------------------------


@pytest.mark.parametrize("rail", RAILS)
class TestRefusals:
    def test_absent_stock_input_refuses_naming_the_gap(self, tmp_path, rail):
        with pytest.raises(core.HeldInputAbsentError, match="stock p3 image bytes"):
            core.compose_overlay_package(
                rail,
                b"",
                _payload_dir(tmp_path, rail),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references={rail: "0" * 64},
                stock_p3_first_member_lengths={rail: 1},
            )

    def test_unattributable_stock_refuses_never_a_cross_model_stand_in(
        self, tmp_path, rail
    ):
        other_stock = _synthetic_stock(init_body=b"#!/bin/sh\nother-era\n")
        refs, lengths = _overrides(rail, _synthetic_stock())
        with pytest.raises(core.Cv1835AuthorError, match="unattributable p3"):
            core.compose_overlay_package(
                rail,
                other_stock,
                _payload_dir(tmp_path, rail),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references=refs,
                stock_p3_first_member_lengths=lengths,
            )

    def test_registered_length_drift_refuses(self, tmp_path, rail):
        stock = _synthetic_stock()
        end = _first_member_end(stock)
        refs = {rail: hashlib.sha256(stock[:end]).hexdigest()}
        with pytest.raises(
            core.Cv1835AuthorError, match="registered admission reference"
        ):
            core.compose_overlay_package(
                rail,
                stock,
                _payload_dir(tmp_path, rail),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references=refs,
                # the length row stays at the REAL registered value: the
                # sha matches but the span length drifts — the L pin must
                # refuse.
                stock_p3_first_member_lengths=None,
            )

    def test_nonpadding_tail_refuses_virgin_capture_required(self, tmp_path, rail):
        stock = _synthetic_stock() + b"\x55" * 8  # a NONPADDING suffix
        refs, lengths = _overrides(rail, stock)
        with pytest.raises(core.Cv1835AuthorError, match="NONPADDING suffix"):
            core.compose_overlay_package(
                rail,
                stock,
                _payload_dir(tmp_path, rail),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references=refs,
                stock_p3_first_member_lengths=lengths,
            )

    def test_missing_payload_export_refuses_naming_the_gap(self, tmp_path, rail):
        stock = _synthetic_stock()
        refs, lengths = _overrides(rail, stock)
        with pytest.raises(
            core.HeldInputAbsentError, match="rootfs-overlay export"
        ):
            core.compose_overlay_package(
                rail,
                stock,
                tmp_path / "not-there",
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references=refs,
                stock_p3_first_member_lengths=lengths,
            )

    def test_wrong_board_payload_refuses(self, tmp_path, rail):
        stock = _synthetic_stock()
        refs, lengths = _overrides(rail, stock)
        payload = _payload_dir(tmp_path, rail)
        (payload / "etc" / "dcentos" / "board_target").write_text(
            "am3-s19jproplus\n", encoding="utf-8"
        )
        with pytest.raises(cop.PayloadContractError):
            core.compose_overlay_package(
                rail,
                stock,
                payload,
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references=refs,
                stock_p3_first_member_lengths=lengths,
            )

    def test_held_loader_absent_refuses_naming_the_gap(self, tmp_path, rail):
        with pytest.raises(core.HeldInputAbsentError, match="gitignored corpus"):
            core.held_stock_p3_image(tmp_path, rail)

    def test_held_loader_sha_mismatch_refuses(self, tmp_path, rail):
        # A file at the donor's pinned path whose bytes are not the pin:
        # the corpus changed under the pin — refuse.
        donor_row = core.CV1835_STOCK_DONORS[rail]
        fake = tmp_path / donor_row.donor_rel
        fake.parent.mkdir(parents=True)
        fake.write_bytes(b"not the donor")
        with pytest.raises(core.Cv1835AuthorError, match="corpus changed under"):
            core.held_stock_p3_image(tmp_path, rail)


class TestUnregisteredRailRefusals:
    """u3s19xph — the standing NO-STOCK-ARTIFACT rail (the named gap)."""

    RAIL = "cv1835-u3s19xph"

    def test_the_held_loader_refuses_with_the_named_routes(self, tmp_path):
        with pytest.raises(
            core.HeldInputAbsentError, match="no registered held stock donor"
        ) as excinfo:
            core.held_stock_p3_image(tmp_path, self.RAIL)
        message = str(excinfo.value)
        assert self.RAIL in message
        # The bounded negative + the two closing routes are named.
        assert "bounded negative" in message
        assert "bench capture" in message

    def test_compose_refuses_never_a_cross_model_stand_in(self, tmp_path):
        with pytest.raises(
            core.HeldInputAbsentError, match="no registered held stock donor"
        ):
            core.compose_overlay_package(
                self.RAIL,
                _synthetic_stock(),
                _payload_dir(tmp_path, self.RAIL),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references={self.RAIL: "0" * 64},
                stock_p3_first_member_lengths={self.RAIL: 1},
            )

    def test_a_donor_row_without_its_admission_reference_refuses(
        self, tmp_path, monkeypatch
    ):
        # A donor row whose rail's admission reference is (hypothetically)
        # unregistered still refuses: the weld reads registrations only.
        # (u3s19xph itself refuses even earlier — no install-target facts
        # row exists for it, an equally honest named gap.)
        monkeypatch.delitem(core.CV1835_STOCK_P3_REFERENCES, "cv1835-s19jpro")
        with pytest.raises(
            core.Cv1835AuthorError, match="no registered admission reference"
        ):
            core.compose_overlay_package(
                "cv1835-s19jpro",
                _synthetic_stock(),
                _payload_dir(tmp_path, "cv1835-s19jpro"),
                tmp_path / "x.tar.gz",
                version="0",
                stock_p3_references=None,
                stock_p3_first_member_lengths=None,
            )

    def test_u3s19xph_has_no_install_target_row_either(self, tmp_path):
        # The full stack of the honest refusal: no donor row, no facts
        # row, no admission row — every layer names its own gap.
        from dcent_toolbox.core.cv1835_overlay_install import (
            Cv1835InstallPlanError,
            plan_cv1835_overlay_install,
        )

        assert "cv1835-u3s19xph" not in CV1835_INSTALL_TARGETS
        with pytest.raises(Cv1835InstallPlanError, match="unknown CV1835 install"):
            plan_cv1835_overlay_install(
                "cv1835-u3s19xph", _synthetic_stock()
            )


@pytest.mark.parametrize("rail", RAILS)
def test_execution_surfaces_refuse_with_the_gate_named(rail):
    with pytest.raises(core.AuthoringExecutionDeniedError) as staging:
        core.stage_package_to_device(rail)
    with pytest.raises(core.AuthoringExecutionDeniedError) as appending:
        core.apply_startup_member_to_device(rail)
    for exc in (staging, appending):
        message = str(exc.value)
        assert rail in message
        assert "promotion gate" in message
        assert "CV1835_STATUS" in message
        assert "6822c0fb1" in message


# --- the synthetic donor-chain proofs (corpus-independent) --------------------


def _synthetic_single_bmu(boot: bytes) -> bytes:
    """A minimal valid single BMU (the parser's law): one BOOT component,
    zero PEM, zero signatures — every structural check satisfied."""
    header = bytearray(2048)
    header[0] = 0x26  # SINGLE_BMU_MAGIC
    header[2:10] = (0x1234_5678_9ABC_DEF0).to_bytes(8, "little")
    struct.pack_into(">H", header, 11, 0b10)  # content bitmap: BOOT bit
    header[13:21] = b"TEST0001"
    struct.pack_into(">H", header, 22, 0)  # pem_length = 0
    header[1304] = 1  # file_count
    header[1309] = 0  # type_id 0 == BOOT.bin
    struct.pack_into(">I", header, 1310, len(boot))
    total = (1 + 9) * 256 + len(boot)
    return bytes(header) + boot + b"\0" * (total - 2048 - len(boot))


def _synthetic_merge_bmu(variant: str, span: bytes) -> bytes:
    """A minimal valid merge BMU carrying ONE partition (the parser's law:
    the partition table starts AT header_len, data follows data_start)."""
    stride = 0xAC  # PARTITION_TABLE_STRIDE
    table_offset = 0x24  # GLOBAL_HEADER_LEN_FIELD (== the header's own size)
    data_start = table_offset + stride
    header = bytearray(table_offset)
    struct.pack_into("<IIIIIII", header, 0,
                     0xABABABAB, 1, table_offset, 1, stride, data_start, 0)
    record = bytearray(stride)
    encoded = variant.encode("ascii")
    record[0x64 : 0x64 + len(encoded)] = encoded
    struct.pack_into("<I", record, 0xA4, data_start)
    struct.pack_into("<I", record, 0xA8, len(span))
    return bytes(header) + bytes(record) + span


class TestSyntheticDonorChains:
    """The two NEW held-loader chains proven on synthetic bytes (the
    s19kpro sd2nand chain is the landed contract, held-class proven)."""

    RAIL = "cv1835-s19jpro"  # a single-bmu-kind rail

    def _weld_to(self, monkeypatch, rail: str, boot: bytes) -> None:
        end = _first_member_end(boot)
        monkeypatch.setattr(
            core, "CV1835_STOCK_P3_REFERENCES",
            {rail: hashlib.sha256(boot[:end]).hexdigest()},
        )
        monkeypatch.setattr(
            core, "CV1835_STOCK_P3_FIRST_MEMBER_BYTES", {rail: end}
        )

    def test_the_single_bmu_chain_extracts_the_boot_component(self, tmp_path, monkeypatch):
        boot = _synthetic_stock()
        donor = tmp_path / "donor.bmu"
        donor.write_bytes(_synthetic_single_bmu(boot))
        row = core.CV1835_STOCK_DONORS[self.RAIL]
        monkeypatch.setitem(
            core.CV1835_STOCK_DONORS,
            self.RAIL,
            replace(row, donor_rel="donor.bmu", donor_sha256=hashlib.sha256(
                donor.read_bytes()).hexdigest()),
        )
        self._weld_to(monkeypatch, self.RAIL, boot)
        assert core.held_stock_p3_image(tmp_path, self.RAIL) == boot

    def test_a_size_law_violation_refuses(self, tmp_path, monkeypatch):
        boot = _synthetic_stock()
        blob = _synthetic_single_bmu(boot)
        donor = tmp_path / "donor.bmu"
        donor.write_bytes(blob + b"\x00" * 256)  # declared size != file size
        row = core.CV1835_STOCK_DONORS[self.RAIL]
        monkeypatch.setitem(
            core.CV1835_STOCK_DONORS,
            self.RAIL,
            replace(row, donor_rel="donor.bmu", donor_sha256=hashlib.sha256(
                donor.read_bytes()).hexdigest()),
        )
        with pytest.raises(core.Cv1835AuthorError, match="single-BMU"):
            core.held_stock_p3_image(tmp_path, self.RAIL)

    def test_the_merge_bmu_chain_extracts_the_cvctrl_boot_component(
        self, tmp_path, monkeypatch
    ):
        rail = "cv1835-s21plus-hydro"  # the merge-kind rail
        boot = _synthetic_stock()
        span = _synthetic_single_bmu(boot)
        donor = tmp_path / "merge.bmu"
        donor.write_bytes(_synthetic_merge_bmu("CVCtrl_H6HB70701", span))
        row = core.CV1835_STOCK_DONORS[rail]
        monkeypatch.setitem(
            core.CV1835_STOCK_DONORS,
            rail,
            replace(
                row,
                donor_rel="merge.bmu",
                donor_sha256=hashlib.sha256(donor.read_bytes()).hexdigest(),
            ),
        )
        self._weld_to(monkeypatch, rail, boot)
        assert core.held_stock_p3_image(tmp_path, rail) == boot

    def test_a_merge_donor_without_its_cvctrl_partition_refuses(
        self, tmp_path, monkeypatch
    ):
        rail = "cv1835-s21plus-hydro"
        boot = _synthetic_stock()
        donor = tmp_path / "merge.bmu"
        donor.write_bytes(
            _synthetic_merge_bmu("AMLCtrl_H6HB70701", _synthetic_single_bmu(boot))
        )
        row = core.CV1835_STOCK_DONORS[rail]
        monkeypatch.setitem(
            core.CV1835_STOCK_DONORS,
            rail,
            replace(
                row,
                donor_rel="merge.bmu",
                donor_sha256=hashlib.sha256(donor.read_bytes()).hexdigest(),
            ),
        )
        with pytest.raises(
            core.Cv1835AuthorError, match="exactly one.*CVCtrl_H6HB70701"
        ):
            core.held_stock_p3_image(tmp_path, rail)


# --- the held ground-truth class (skip-with-reason where the corpus is absent) ---


@pytest.mark.parametrize("rail", RAILS)
class TestHeldGroundTruth:
    def test_the_held_donor_loads_with_every_pin_verified(self, rail):
        donor_path = REPO_ROOT / core.CV1835_STOCK_DONORS[rail].donor_rel
        if not donor_path.is_file():
            pytest.skip(HELD_REASON)
        image = core.held_stock_p3_image(REPO_ROOT, rail)
        end = _first_member_end(image)
        # The registered reference + length ARE the held bytes (the weld
        # closes against the real donor, not just the synthetic fixture).
        assert end == CV1835_STOCK_P3_FIRST_MEMBER_BYTES[rail]
        assert hashlib.sha256(image[:end]).hexdigest() == (
            CV1835_STOCK_P3_REFERENCES[rail]
        )

    def test_ground_truth_round_trip_on_real_held_bytes(self, tmp_path, rail):
        donor_path = REPO_ROOT / core.CV1835_STOCK_DONORS[rail].donor_rel
        if not donor_path.is_file():
            pytest.skip(HELD_REASON)
        image = core.held_stock_p3_image(REPO_ROOT, rail)
        # No overrides: the REAL registered rows admit the REAL bytes.
        package = core.compose_overlay_package(
            rail,
            image,
            _payload_dir(tmp_path, rail),
            tmp_path / f"dcent-cv-overlay-{rail}-held.tar.gz",
            version="0.1.0",
        )
        assert package.manifest["admission_weld"]["stock_p3_first_member_sha256"] == (
            CV1835_STOCK_P3_REFERENCES[rail]
        )
        report = core.rehearse_overlay_authoring(package)
        assert report["rehearsal_passed"] is True
        assert report["sig_span_transparency"]["verify_span_sha256"] == (
            CV1835_STOCK_P3_REFERENCES[rail]
        )

    def test_corroborating_copies_are_byte_identical_where_held(self, rail):
        row = core.CV1835_STOCK_DONORS[rail]
        donor_path = REPO_ROOT / row.donor_rel
        if not donor_path.is_file():
            pytest.skip(HELD_REASON)
        if not row.corroborating_rel:
            pytest.skip(
                f"{rail}: only one copy held — the donor sha is the whole pin"
            )
        corroborating = REPO_ROOT / row.corroborating_rel
        if not corroborating.is_file():
            pytest.skip(f"{rail}: corroborating copy absent — the primary pin holds")
        assert hashlib.sha256(corroborating.read_bytes()).hexdigest() == (
            row.donor_sha256
        )
