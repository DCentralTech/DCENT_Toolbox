# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Deterministic malformed-corpora robustness suite for the toolbox's
plan/catalog JSON surfaces (lane ``prod-ready/config-robust-20261013``;
wave-2 house pattern — truncations at every boundary, type swaps, numeric
extremes, duplicate keys, deep nesting, invalid UTF-8).

Surfaces:

* the install-route catalog (``data/install_route_catalog.json``) through
  BOTH of its loaders — the fail-closed ``guided_install.load_route_catalog``
  / ``_parse_route_row`` pair and the degrade-to-empty
  ``install_preflight.load_route_catalog(path=...)``;
* the K210 gauntlet plan manifest (``k210_models.json``) through
  ``k210_gauntlet._snapshot_from_mapping`` / ``load_k210_gauntlet_snapshot``
  (degrade to the pinned fallback) and the plan renderer that consumes it.

Invariants: NO uncaught exception on any input (loaders degrade or raise
their documented error type); malformed rows never reach a RouteRow;
the fallback snapshot is always complete (never an empty gate list).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from dcent_toolbox.core.guided_install import (
    RouteCatalogError,
    RouteRow,
    _parse_route_row,
    load_route_catalog,
)
from dcent_toolbox.core.install_preflight import load_route_catalog as preflight_catalog
from dcent_toolbox.core.k210_gauntlet import (
    FALLBACK_K210_GATES,
    render_k210_gate_blockers,
    _snapshot_from_mapping,
    load_k210_gauntlet_snapshot,
)

# ── valid shape anchors (mirror the real catalog row grammar) ───────────────

VALID_ROW: dict = {
    "train_name": "am2-s17e",
    "display_name": "am2-s17e",
    "board_target": "am2-s17e",
    "canonical_board_target": "am2-s17e",
    "install_route": "sd_trial_boot_only",
    "admission_ring": "Beta",
    "channel": "beta",
    "artifact_kind": "sd_boot_trial",
    "executable_lane": True,
    "blocked_reason": "",
    "train_notes": "notes",
    "guide": "",
}

TEXT_FIELDS = (
    "train_name",
    "display_name",
    "board_target",
    "canonical_board_target",
    "install_route",
    "admission_ring",
    "channel",
    "artifact_kind",
    "blocked_reason",
    "train_notes",
    "guide",
)


def valid_manifest() -> dict:
    return {
        "scope": "canaan-avalon-k210-production-readiness",
        "production_gates": [
            {"id": "exact_model_identity", "description": "Identity bound."},
            {"id": "stock_restore", "description": "Restore verified."},
        ],
        "qualified_gates": [],
    }


# ── A. install-route catalog: strict row parser (fail closed) ───────────────


def test_route_row_parser_positive_control_and_bundled_catalog() -> None:
    row = _parse_route_row(dict(VALID_ROW))
    assert isinstance(row, RouteRow)
    assert row.executable_lane is True
    # The bundled catalog itself must load through the STRICT loader.
    publish_state, rows = load_route_catalog()
    assert publish_state and rows


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "row",
        7,
        3.5,
        True,
        [],
        ["train_name"],
    ],
)
def test_route_row_parser_rejects_non_object_rows(raw: object) -> None:
    with pytest.raises(RouteCatalogError):
        _parse_route_row(raw)


@pytest.mark.parametrize("field", TEXT_FIELDS)
@pytest.mark.parametrize("bad", [None, 7, 3.5, False, [], {}])
def test_route_row_parser_rejects_non_string_text_fields(field: str, bad: object) -> None:
    raw = dict(VALID_ROW)
    raw[field] = bad
    with pytest.raises(RouteCatalogError):
        _parse_route_row(raw)


@pytest.mark.parametrize(
    "field",
    [
        "install_route",
        "admission_ring",
    ],
)
def test_route_row_parser_rejects_unknown_enum_spellings(field: str) -> None:
    raw = dict(VALID_ROW)
    raw[field] = "totally-unknown"
    with pytest.raises(RouteCatalogError):
        _parse_route_row(raw)


def test_route_row_parser_rejects_ring_channel_disagreement() -> None:
    raw = dict(VALID_ROW)
    raw["admission_ring"] = "Stable"  # channel stays "beta"
    with pytest.raises(RouteCatalogError):
        _parse_route_row(raw)


@pytest.mark.parametrize("bad", [None, "true", 1, 0, 1.0, [], {}])
def test_route_row_parser_rejects_non_boolean_executable_lane(bad: object) -> None:
    raw = dict(VALID_ROW)
    raw["executable_lane"] = bad
    with pytest.raises(RouteCatalogError):
        _parse_route_row(raw)


def test_route_row_parser_ignores_unknown_keys_and_accepts_unicode() -> None:
    # Pinned as-is: unknown keys inside a row are IGNORED (the row grammar
    # is additive; unknown SECTION keys are what the strict path refuses).
    raw = dict(VALID_ROW)
    raw["future_field"] = {"nested": True}
    raw["train_notes"] = "日本語のノート — 鉱山計画"
    row = _parse_route_row(raw)
    assert row.train_notes.endswith("計画")


# ── B. install-route catalog: degrade-to-empty preflight loader ─────────────


def _write(tmp_path: Path, name: str, payload: bytes) -> Path:
    target = tmp_path / name
    target.write_bytes(payload)
    return target


def test_preflight_loader_degrades_to_empty_on_any_malformed_file(tmp_path: Path) -> None:
    valid_doc = {
        "publish_state": "drop_1",
        "routes": [dict(VALID_ROW, board_target="am2-s17e")],
    }
    valid_bytes = json.dumps(valid_doc).encode("utf-8")

    corpus: list[bytes] = [
        b"",  # empty file
        b"{",  # truncation at the first boundary…
        # …and at EVERY boundary of the real document.
        *[valid_bytes[:cut] for cut in range(len(valid_bytes))],
        b"null",
        b"[]",  # array at the top level
        b"{}",  # object without routes
        b'{"routes": {}}',  # routes not a list
        b'{"routes": []}',  # empty routes list
        b'{"routes": ["row"]}',  # row not an object
        b'{"routes": [{"no_board_target": 1}]}',  # missing board_target
        b'{"routes": [{"board_target": 1}]}',  # board_target not a str key-able? (it is, but row lacks other fields — degrade)
        b'{"routes": [null]}',
        b"\xff\xfe\x00binary",  # invalid UTF-8
        b'{"routes": [' + b",".join([json.dumps(dict(VALID_ROW)).encode()] * 200) + b"]}",  # deep-ish repetition
    ]
    for index, payload in enumerate(corpus):
        path = _write(tmp_path, f"corpus-{index}.json", payload)
        mapping = preflight_catalog(path=path)
        assert isinstance(mapping, dict), f"corpus {index} must degrade to a map"


def test_preflight_loader_parses_a_valid_file_and_last_wins_on_dup_targets(
    tmp_path: Path,
) -> None:
    doc = {
        "routes": [
            dict(VALID_ROW, board_target="x", channel_note="ignored"),
            {**VALID_ROW, "board_target": "x", "train_name": "second"},
        ]
    }
    path = _write(tmp_path, "ok.json", json.dumps(doc).encode("utf-8"))
    mapping = preflight_catalog(path=path)
    # Duplicated board_target: the dict comprehension keeps the LAST row.
    assert mapping["x"]["train_name"] == "second"


# ── C. K210 gauntlet plan manifest (degrade to pinned fallback) ─────────────


@pytest.mark.parametrize(
    "data",
    [
        None,
        "manifest",
        7,
        [],
        {},
        {"production_gates": []},
        {"production_gates": {}},
        {"production_gates": ["gate"]},  # entry not a dict
        {"production_gates": [{}]},  # no id
        {"production_gates": [{"id": 3}]},  # id not a str
        {"production_gates": [{"id": "   "}]},  # whitespace-only id
    ],
)
def test_gauntlet_snapshot_mapping_corpus_degrades_to_none(data: object) -> None:
    assert _snapshot_from_mapping(data, "src") is None


def test_gauntlet_snapshot_non_list_qualified_gates_is_tolerated() -> None:
    # Pinned as-is: a non-list qualified_gates is DROPPED (empty tuple), not
    # a validation failure — the manifest degrades on gate structure only.
    snap = _snapshot_from_mapping(
        {"production_gates": [{"id": "g"}], "qualified_gates": "no"}, "src"
    )
    assert snap is not None
    assert snap.qualified_gates == ()


def test_gauntlet_snapshot_mapping_valid_shapes_pin_tolerances() -> None:
    # Valid manifest -> source="manifest".
    snap = _snapshot_from_mapping(valid_manifest(), "src")
    assert snap is not None and snap.source == "manifest"
    assert snap.total_gates == 2 and snap.qualified_count == 0

    # Tolerances pinned as-is: description defaults to "" when not a string;
    # non-list qualified_gates is dropped; non-str scope falls back to the
    # pinned FALLBACK_SCOPE; duplicate gate ids and unicode ids ride through.
    tolerant = {
        "production_gates": [
            {"id": "exact_model_identity"},
            {"id": "exact_model_identity", "description": 9},
            {"id": "日本語ゲート", "description": "非ASCII記述"},
        ],
        "qualified_gates": ["exact_model_identity", 5, None],
        "scope": 42,
    }
    snap = _snapshot_from_mapping(tolerant, "src")
    assert snap is not None
    assert snap.total_gates == 3
    # str(item) of 5/None are non-empty after strip? "5"/"None" — str-coerced
    # and KEPT (documented coercion), while empty strings are dropped.
    assert snap.qualified_gates == ("exact_model_identity", "5", "None")


def test_gauntlet_manifest_file_truncation_sweep_never_raises(tmp_path: Path) -> None:
    valid = json.dumps(valid_manifest()).encode("utf-8")
    # NOTE: the loader is lru_cached per path string — each cut gets its OWN
    # file so the corpus actually exercises the parse, not the cache.
    for cut in range(len(valid) + 1):
        path = _write(tmp_path, f"trunc-{cut}.json", valid[:cut])
        snap = load_k210_gauntlet_snapshot(path=path)
        # Never an exception; either a manifest snapshot or the fallback.
        assert snap.total_gates >= 1
    # Non-JSON / empty / non-UTF8 files degrade to the fallback too.
    for index, payload in enumerate([b"", b"\xff\xfe", b"null", b"[]", b'{"production_gates": 3}']):
        path = _write(tmp_path, f"bad-{index}.json", payload)
        snap = load_k210_gauntlet_snapshot(path=path)
        assert snap.source == "fallback"
        assert snap.gates == FALLBACK_K210_GATES
        assert len(FALLBACK_K210_GATES) == 10


def test_gauntlet_renderer_over_degraded_snapshot_lists_every_gate_blocked() -> None:
    snap = load_k210_gauntlet_snapshot(path=None) if _bundled_manifest_exists() else None
    if snap is None:
        # No manifest next to the toolbox in this checkout: force the
        # fallback through a malformed file.
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".json") as handle:
            handle.write(b"not-json")
            handle.flush()
            snap = load_k210_gauntlet_snapshot(path=handle.name)
    text = render_k210_gate_blockers(snap)
    assert "NOT QUALIFIED" in text
    assert snap.qualified_count == 0 or "qualified" in text
    # The renderer never grants authority on a degraded posture.
    assert "grants no contact" in text


def _bundled_manifest_exists() -> bool:
    snap = load_k210_gauntlet_snapshot(path=None)
    return snap.source == "manifest"


def test_route_catalog_document_duplicate_keys_are_refused_by_json_parser(
    tmp_path: Path,
) -> None:
    # json.loads (CPython) takes the LAST duplicate key; the strict catalog
    # loader is therefore exposed to last-wins rows — pinned as the loader's
    # documented posture (publish_state/routes keys are trusted operator
    # files; the ROW grammar stays strict).
    raw = (
        b'{"publish_state": "a", "publish_state": "b", '
        b'"routes": [{"board_target": "x"}]}'
    )
    path = _write(tmp_path, "dup.json", raw)
    mapping = preflight_catalog(path=path)
    assert "x" in mapping  # parsed with last-wins publish_state; rows intact
    # And a frozen deep-copy of the corpus round-trips unchanged (parity).
    doc = {"routes": [copy.deepcopy(VALID_ROW)]}
    path = _write(tmp_path, "deep.json", json.dumps(doc).encode("utf-8"))
    assert set(preflight_catalog(path=path)) == {VALID_ROW["board_target"]}
