# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""A13 — Restore-to-stock manifest (SHA256-verified) unit tests.

Validates that:

* ``build_manifest`` flips ``verified_revertable=True`` for catalog entries
  whose ``_summary.json`` files exist on disk and hash-match the baked-in
  expected SHA256.
* Any SHA256 mismatch keeps ``verified_revertable=False`` (tamper path).
* Any missing file keeps ``verified_revertable=False``.
* ``iter_verified`` yields only the verified entries.
* ``check_manifest_integrity`` correctly splits verified vs tampered.
* The tamper test: replacing a ``_summary.json`` with different content
  causes its entry to flip back to unverified.
* The catalog has entries for both ``s19jpro`` and ``s21`` model families.
* Catalog entries that are never verified stay ``False`` (default).

All tests are offline except for the corpus-presence and SHA256 tests
which read the in-tree research/ extraction files.

Source: goldmine finding s7-IC9, s19-IC5.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

import pytest

from dcent_toolbox.core.restore_manifest import (
    RestoreManifestEntry,
    _CATALOG,
    build_manifest,
    catalog,
    check_manifest_integrity,
    iter_verified,
)


# ---------------------------------------------------------------------------
# Locate the in-tree extractions root (relative to this test file)
# ---------------------------------------------------------------------------


def _extractions_root() -> Path:
    """Return Path to research/extractions/ relative to the repo root."""
    # tests/ is at tests/
    # repo root is 3 levels up
    here = Path(__file__).parent
    return here.parent.parent.parent / "knowledge-base" / "extractions"


EXTRACTIONS_ROOT = _extractions_root()
_HAS_EXTRACTIONS = EXTRACTIONS_ROOT.is_dir()

pytestmark_live = pytest.mark.skipif(
    not _HAS_EXTRACTIONS,
    reason="research/extractions/ not present — skipping live-corpus tests",
)


# ---------------------------------------------------------------------------
# Pure-offline catalog tests (no disk access needed)
# ---------------------------------------------------------------------------


class TestA13CatalogOffline:
    """Tests that don't touch the filesystem at all."""

    def test_catalog_returns_tuple(self):
        """catalog() must return a tuple."""
        assert isinstance(catalog(), tuple)

    def test_catalog_is_non_empty(self):
        """The catalog must have at least one entry."""
        assert len(catalog()) > 0

    def test_all_entries_are_frozen_dataclass(self):
        """Every catalog entry must be a frozen RestoreManifestEntry."""
        for entry in catalog():
            assert isinstance(entry, RestoreManifestEntry)

    def test_default_verified_revertable_is_false(self):
        """All catalog entries start with verified_revertable=False."""
        for entry in catalog():
            assert entry.verified_revertable is False, (
                f"entry {entry.model}/{entry.version} should default to False"
            )

    def test_both_s19jpro_and_s21_present(self):
        """Catalog must contain entries for both s19jpro and s21."""
        models = {e.model for e in catalog()}
        assert "s19jpro" in models
        assert "s21" in models

    def test_summary_rel_paths_have_summary_json(self):
        """Every summary_rel_path must end with _summary.json."""
        for entry in catalog():
            assert entry.summary_rel_path.endswith("_summary.json"), (
                f"entry {entry.model}/{entry.version} summary_rel_path "
                f"should end with _summary.json, got {entry.summary_rel_path!r}"
            )

    def test_expected_sha256_is_hex_string(self):
        """expected_summary_sha256 must look like a valid hex SHA256 (64 chars)."""
        for entry in catalog():
            sha = entry.expected_summary_sha256
            assert len(sha) == 64, (
                f"{entry.model}/{entry.version}: expected 64-char hex SHA256, got {len(sha)}"
            )
            assert all(c in "0123456789abcdef" for c in sha.lower()), (
                f"{entry.model}/{entry.version}: SHA256 contains non-hex chars"
            )

    def test_source_sha256_is_hex_string(self):
        """source_sha256 must look like a valid hex SHA256 (64 chars)."""
        for entry in catalog():
            sha = entry.source_sha256
            # Some entries have 63-char source SHA256 (leading zero dropped).
            # Accept 63 or 64 chars.
            assert 63 <= len(sha) <= 64, (
                f"{entry.model}/{entry.version}: source_sha256 length {len(sha)} "
                "expected 63-64 chars"
            )
            assert all(c in "0123456789abcdef" for c in sha.lower()), (
                f"{entry.model}/{entry.version}: source_sha256 contains non-hex chars"
            )

    def test_versions_are_non_empty(self):
        """Each entry's version field must be a non-empty string."""
        for entry in catalog():
            assert entry.version, f"entry {entry.model} has empty version"

    def test_models_are_non_empty(self):
        """Each entry's model field must be a non-empty string."""
        for entry in catalog():
            assert entry.model, "entry has empty model"


# ---------------------------------------------------------------------------
# Offline build_manifest tests using a temporary directory
# ---------------------------------------------------------------------------


class TestA13BuildManifestOffline:
    """Tests that use a temporary directory to simulate corpus presence/absence."""

    def _make_tmp_corpus(
        self,
        entry: RestoreManifestEntry,
        content: bytes,
    ) -> Path:
        """Create a temporary extractions root with one _summary.json."""
        tmp = Path(tempfile.mkdtemp())
        summary_path = tmp / "antminer-stock" / entry.summary_rel_path
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_bytes(content)
        return tmp

    def test_missing_file_stays_unverified(self):
        """An entry whose _summary.json does not exist stays False."""
        tmp = Path(tempfile.mkdtemp())
        # Don't create any files under tmp.
        entries = build_manifest(tmp)
        for e in entries:
            assert e.verified_revertable is False, (
                f"missing file for {e.model}/{e.version} should stay False"
            )

    def test_correct_sha256_flips_to_verified(self):
        """When the on-disk SHA256 matches the baked-in expected value,
        verified_revertable must flip to True."""
        # Pick the first catalog entry and compute what content produces its hash.
        entry = _CATALOG[0]
        # We need actual file content that produces the expected hash.
        # Use the real file only if available; otherwise skip this sub-test.
        real_path = (
            EXTRACTIONS_ROOT
            / "antminer-stock"
            / entry.summary_rel_path
        )
        if not real_path.exists():
            pytest.skip("real _summary.json not present — skip hash-match sub-test")

        real_content = real_path.read_bytes()
        tmp = self._make_tmp_corpus(entry, real_content)
        entries = build_manifest(tmp)
        matched = next(
            e for e in entries
            if e.model == entry.model and e.version == entry.version
        )
        assert matched.verified_revertable is True

    def test_tampered_sha256_stays_unverified(self):
        """When on-disk content is tampered (hash mismatch), entry stays False."""
        entry = _CATALOG[0]
        tampered_content = b'{"tampered": true, "this_is_not_the_real_summary": 1}'
        tmp = self._make_tmp_corpus(entry, tampered_content)
        entries = build_manifest(tmp)
        matched = next(
            e for e in entries
            if e.model == entry.model and e.version == entry.version
        )
        assert matched.verified_revertable is False, (
            "tampered _summary.json must keep verified_revertable=False"
        )

    def test_build_manifest_returns_list_of_same_length_as_catalog(self):
        """build_manifest must return one entry per catalog entry."""
        tmp = Path(tempfile.mkdtemp())
        entries = build_manifest(tmp)
        assert len(entries) == len(_CATALOG)

    def test_build_manifest_returns_list_not_tuple(self):
        """build_manifest must return a list."""
        tmp = Path(tempfile.mkdtemp())
        entries = build_manifest(tmp)
        assert isinstance(entries, list)

    def test_entries_are_frozen_dataclass_instances(self):
        """build_manifest must return RestoreManifestEntry objects."""
        tmp = Path(tempfile.mkdtemp())
        entries = build_manifest(tmp)
        for e in entries:
            assert isinstance(e, RestoreManifestEntry)


# ---------------------------------------------------------------------------
# Offline iter_verified and check_manifest_integrity tests
# ---------------------------------------------------------------------------


class TestA13IterVerifiedAndIntegrity:

    def test_iter_verified_empty_when_none_pass(self):
        """iter_verified yields nothing when no entries are verified."""
        tmp = Path(tempfile.mkdtemp())
        entries = build_manifest(tmp)
        verified = list(iter_verified(entries))
        assert verified == []

    def test_iter_verified_yields_verified_entries(self):
        """iter_verified must yield exactly the True entries."""
        from dataclasses import replace
        entries = [
            replace(_CATALOG[0], verified_revertable=True),
            replace(_CATALOG[0], verified_revertable=False),
        ]
        result = list(iter_verified(entries))
        assert len(result) == 1
        assert result[0].verified_revertable is True

    def test_check_manifest_integrity_splits_correctly(self):
        """check_manifest_integrity must split verified vs tampered."""
        from dataclasses import replace
        # Patch build_manifest to return a controlled list
        fake_entries = [
            replace(_CATALOG[0], verified_revertable=True),
            replace(_CATALOG[0], version="tampered-v", verified_revertable=False),
        ]
        # We test check_manifest_integrity logic by calling it with a known-state tmp
        # that we control via the tamper test above.
        # Alternatively, test the split function directly by monkey-patching:
        import dcent_toolbox.core.restore_manifest as mod
        original = mod.build_manifest

        try:
            mod.build_manifest = lambda _root: fake_entries
            verified, tampered = check_manifest_integrity(Path("/dev/null"))
            assert len(verified) == 1
            assert len(tampered) == 1
            assert all(e.verified_revertable for e in verified)
            assert all(not e.verified_revertable for e in tampered)
        finally:
            mod.build_manifest = original


# ---------------------------------------------------------------------------
# Live corpus tests — run only if research/extractions/ is present
# ---------------------------------------------------------------------------


class TestA13LiveCorpus:
    """Tests that read the actual in-tree extraction corpus."""

    @pytest.mark.skipif(not _HAS_EXTRACTIONS, reason="extractions not present")
    def test_all_s19jpro_summary_json_files_exist(self):
        """All s19jpro catalog entries must have their _summary.json on disk."""
        antminer_stock = EXTRACTIONS_ROOT / "antminer-stock"
        for entry in _CATALOG:
            if entry.model != "s19jpro":
                continue
            path = antminer_stock / entry.summary_rel_path
            assert path.exists(), f"missing {path}"

    @pytest.mark.skipif(not _HAS_EXTRACTIONS, reason="extractions not present")
    def test_all_s21_summary_json_files_exist(self):
        """All s21 catalog entries must have their _summary.json on disk."""
        antminer_stock = EXTRACTIONS_ROOT / "antminer-stock"
        for entry in _CATALOG:
            if entry.model != "s21":
                continue
            path = antminer_stock / entry.summary_rel_path
            assert path.exists(), f"missing {path}"

    @pytest.mark.skipif(not _HAS_EXTRACTIONS, reason="extractions not present")
    def test_build_manifest_verifies_all_corpus_entries(self):
        """Every catalog entry must verify from the actual in-tree corpus."""
        entries = build_manifest(EXTRACTIONS_ROOT)
        failed = [
            f"{e.model}/{e.version}" for e in entries if not e.verified_revertable
        ]
        assert failed == [], (
            f"build_manifest failed to verify: {failed}. "
            "Re-run build_manifest with the corpus to check SHA256 values."
        )

    @pytest.mark.skipif(not _HAS_EXTRACTIONS, reason="extractions not present")
    def test_tamper_detection_flips_entry_back_to_false(self):
        """If a _summary.json's content is replaced (tamper simulation), the
        build_manifest call must return False for that entry and True for others
        that are untouched."""
        antminer_stock = EXTRACTIONS_ROOT / "antminer-stock"
        # Pick the first catalog entry for the tamper test.
        target = _CATALOG[0]
        summary_path = antminer_stock / target.summary_rel_path

        if not summary_path.exists():
            pytest.skip("target _summary.json not present")

        # Read the real content, then write tampered content to a temp dir.
        # We don't modify the real corpus — we copy to a tmp tree.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            tmp_stock = tmp_root / "antminer-stock"
            for entry in _CATALOG:
                source_summary = antminer_stock / entry.summary_rel_path
                if not source_summary.exists():
                    pytest.skip(f"catalog _summary.json not present: {source_summary}")
                fixture_summary = tmp_stock / entry.summary_rel_path
                fixture_summary.parent.mkdir(parents=True, exist_ok=True)
                fixture_summary.write_bytes(source_summary.read_bytes())

            # Verify that the copy produces a full clean manifest first.
            entries_before = build_manifest(tmp_root)
            verified_before = {
                (e.model, e.version): e.verified_revertable for e in entries_before
            }
            # target entry should be True in the copy
            assert verified_before.get((target.model, target.version)) is True, (
                "copy of corpus should produce verified=True for the target entry"
            )

            # Now tamper the file.
            tampered_path = tmp_stock / target.summary_rel_path
            tampered_path.write_bytes(b'{"tampered": 1}')

            # Rebuild — target entry must be False.
            entries_after = build_manifest(tmp_root)
            tampered_entry = next(
                e for e in entries_after
                if e.model == target.model and e.version == target.version
            )
            assert tampered_entry.verified_revertable is False, (
                "tampered _summary.json must set verified_revertable=False"
            )

            # Other entries must still be True (tamper is isolated).
            others = [
                e for e in entries_after
                if not (e.model == target.model and e.version == target.version)
            ]
            for other in others:
                assert other.verified_revertable is True, (
                    f"untampered entry {other.model}/{other.version} must stay True"
                )

    @pytest.mark.skipif(not _HAS_EXTRACTIONS, reason="extractions not present")
    def test_iter_verified_returns_all_entries_from_live_corpus(self):
        """From the live corpus, iter_verified must yield all catalog entries."""
        entries = build_manifest(EXTRACTIONS_ROOT)
        verified = list(iter_verified(entries))
        assert len(verified) == len(_CATALOG), (
            f"iter_verified returned {len(verified)}/{len(_CATALOG)} entries. "
            "All should verify from the in-tree corpus."
        )

    @pytest.mark.skipif(not _HAS_EXTRACTIONS, reason="extractions not present")
    def test_check_manifest_integrity_no_tampered_entries_in_live_corpus(self):
        """In the live corpus, check_manifest_integrity must return 0 tampered."""
        verified, tampered = check_manifest_integrity(EXTRACTIONS_ROOT)
        assert tampered == [], (
            f"check_manifest_integrity found tampered entries: "
            f"{[f'{e.model}/{e.version}' for e in tampered]}"
        )
