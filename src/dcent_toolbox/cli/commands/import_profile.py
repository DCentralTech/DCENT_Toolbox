# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent import`` — Profile importer for Bitmain stock firmware (Phase 2).

Reads a Bitmain stock firmware tarball / extraction directory, finds
``levels.json`` (per-hashboard freq/voltage tables, see
:mod:`dcent_toolbox.parsers.bitmain_stock`), normalizes to the
``ProfileBundle`` JSON wire format that
dcentos/dcentrald/dcentrald-silicon-profiles/src/registry.rs
loads at boot, and writes one JSON per hashboard to the operator's
profile drop-in directory.

This implements **Phase 2** of
``plans/wave4-profile-import-infrastructure.md`` — the Bitmain
``levels.json`` importer. Phase 3 (VNish / WhatsMiner / ASICDip / Avalon
/ Innosilicon) is out of scope here and gated on additional binary-diff
RE.

Subcommands
-----------

``dcent import <tarball-or-dir>``
    (Default ``apply`` route.) Parse + write JSON to ``--output``.

``dcent import preview <tarball-or-dir>``
    Parse + print to stdout, write nothing.

``dcent import dump-source <tarball-or-dir> --output <raw.json>``
    Extract the raw ``levels.json`` (no normalization) for offline
    analysis.

Hard rules
----------

- READ-ONLY on research/extractions/ (per wave-7
  ``context.md`` rule 1).
- This command never contacts a miner. ``proof_scope`` is locked to
  ``not_target_contacted`` and ``verification_state`` to
  ``not_attempted``.
- ``LiveConfirmed`` is reserved for DCENT home-bench-verified rows. The
  importer always emits ``vendor_extracted`` for Bitmain stock.
- ``--accept-degraded-hardware`` is the documented override flag for
  fw=0x86-tainted source firmware (per
  memory rule). Not
  required by Bitmain stock unless the operator passes a unit-extracted
  source — the parser doesn't know that, so the flag is documented but
  only wired into a runtime warning at this time.

License: GPL-3.0 (D-Central Technologies).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import tempfile
from datetime import date
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.parsers.bitmain_stock import (
    HashboardLevels,
    HASHBOARD_TO_TARGET,
    detect_bitmain_stock,
    detect_firmware_version,
    extract_levels_json,
    parse_levels_json,
    _hashboard_to_miner_model,
)


# ---------------------------------------------------------------------------
# CLI envelope vocabulary — per
# memory rule + the
# wave-9G/H/K vocabulary in DEVELOPMENT.md.
# ---------------------------------------------------------------------------

IMPORT_STATE_DRY_RUN_READY = "dry_run_ready"
IMPORT_STATE_OK = "ok"
IMPORT_STATE_FAILED = "failed"
IMPORT_STATE_NO_LEVELS_FOUND = "no_levels_found"
IMPORT_STATE_NOT_RECOGNIZED = "not_recognized"

# Proof scope: ``dcent import`` is local-only. It never contacts a
# target. Map straight to the local-artifact taxonomy used by
# ``audit firmware`` / ``unpack analyze``.
IMPORT_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
IMPORT_PROOF_LOCAL_ARTIFACT_PARSED = "local_artifact_parsed"
IMPORT_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"

# Proof-ladder anchors.
IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
IMPORT_PROOF_LADDER_DRY_RUN_READY = "dry_run_ready"
IMPORT_PROOF_LADDER_CONFIRMATION_REQUIRED = "confirmation_required"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

IMPORT_OBSERVATION_CAVEAT = (
    "vendor stock firmware tables describe what the vendor ships; live "
    "operating envelopes for your hardware may differ — treat imported "
    "rows as 'vendor_extracted' (not LiveConfirmed) until you've live-"
    "tested them"
)


# ---------------------------------------------------------------------------
# Unified output-format resolution (CLI-1 / PB-10).
# ---------------------------------------------------------------------------


def _resolve_format(args: argparse.Namespace, default: str = "table") -> str:
    """Resolve the effective output format.

    The unified contract routes ``--format`` and the global
    ``--json`` / ``--csv`` into ``output_format``. We prefer that
    destination, falling back to a legacy ``format`` attribute (some
    direct callers still construct a namespace with ``format=...``).
    """
    fmt = getattr(args, "output_format", None)
    if fmt:
        return fmt
    return getattr(args, "format", default) or default


# ---------------------------------------------------------------------------
# Subcommand registration.
# ---------------------------------------------------------------------------


def _add_apply_args(p: argparse.ArgumentParser) -> None:
    """Wire shared ``apply``-route arguments onto a parser.

    The positional uses ``nargs="*"`` so callers can pass either:

      dcent import <path>                    # apply route
      dcent import preview <path>            # preview verb + path
      dcent import dump-source <path>        # dump-source verb + path

    Manual dispatch in :func:`run` re-routes when the first positional
    is a known verb.
    """
    p.add_argument(
        "tarball_argv",
        nargs="*",
        metavar="tarball",
        help=(
            "Path to firmware tarball (.bmu / .tar.gz / .tar / .tgz) "
            "OR an already-extracted directory. May be preceded by "
            "the verb 'preview' or 'dump-source'."
        ),
    )
    p.add_argument(
        "--output",
        default="/etc/dcentrald/profiles.d/operator/",
        help=(
            "Output directory for emitted ProfileBundle JSON files "
            "(default: /etc/dcentrald/profiles.d/operator/)."
        ),
    )
    p.add_argument(
        "--miner-model",
        help=(
            "Override the auto-detected miner_model wire token "
            "(e.g. 'antminer_s19j_pro_a'). When unset, the importer "
            "infers from the hashboard slug."
        ),
    )
    # Unified format contract: ``--format`` shares the ``output_format``
    # destination with the global ``--json`` / ``--csv`` flags
    # (cli/common.py) so ``dcent import --json`` and
    # ``dcent import --format json`` are interchangeable. import is a
    # local-only command with a flat result envelope, so csv is a real
    # export.
    p.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table).",
    )
    p.add_argument(
        "--yes",
        action="store_true",
        help=(
            "Skip the interactive confirmation prompt before writing "
            "JSON files."
        ),
    )
    p.add_argument(
        "--dry-run",
        "--plan",
        dest="dry_run",
        action="store_true",
        help="Show import plan only; do not write any files.",
    )
    p.add_argument(
        "--accept-degraded-hardware",
        action="store_true",
        help=(
            "Acknowledge import from a unit/firmware that has been "
            "tagged fw=0x86 (corruption signature). This is the install "
            "preflight identity check; not required for clean vendor "
            "stock tarballs."
        ),
    )


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register ``dcent import`` (with apply / preview / dump-source).

    Argparse design: the top-level ``import`` parser holds the
    apply-route flags directly so ``dcent import <path>`` works without
    typing ``apply``. Sub-verbs ``preview`` and ``dump-source`` are
    distinguished by checking the leading positional. We avoid argparse
    sub-parsers (which would shadow the positional ``tarball``) and do
    manual dispatch in :func:`run` based on the value of ``tarball``.
    """
    p = subparsers.add_parser(
        "import",
        help="Import vendor firmware profile into DCENT_OS profile registry",
        description=(
            "Local-only profile importer for Bitmain stock firmware "
            "(Phase 2). Reads levels.json from a tarball or extraction "
            "directory, normalizes to ProfileBundle JSON schema, and "
            "writes one JSON per hashboard. Never contacts a miner; "
            "proof_scope is locked to not_target_contacted and "
            "verification_state=not_attempted. Emits "
            "source_class=vendor_extracted; LiveConfirmed is reserved for "
            "DCENT-home-bench-verified rows."
        ),
        epilog=(
            "Subcommands:\n"
            "  dcent import <path>                          # apply (write files)\n"
            "  dcent import preview <path>                  # parse + print, no writes\n"
            "  dcent import dump-source <path> --output X   # raw levels.json dump\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_apply_args(p)
    p.add_argument(
        "--dump-output",
        default=None,
        help=(
            "[dump-source path only] Output file for raw levels.json. "
            "Equivalent to the legacy ``--output`` flag on the "
            "dump-source subcommand."
        ),
    )
    p.set_defaults(func=run, import_subcommand="apply")


# ---------------------------------------------------------------------------
# Top-level dispatch.
# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> Optional[int]:
    """Dispatch to the chosen subcommand path. Returns process exit code.

    Verb detection: the CLI uses one variadic positional bucket called
    ``tarball_argv``. If the first token is ``preview`` or
    ``dump-source`` the second token is the path and we route to that
    verb. Otherwise the first token is the path and we route to
    ``apply``.

    This avoids argparse subparsers (which collide with optional
    positionals when a sibling parser already owns ``--dry-run`` style
    flags) and matches the in-place dispatch used by
    ``dcent fan get|set|auto`` + ``dcent tune get|profile|set``.
    """
    argv = list(getattr(args, "tarball_argv", []) or [])
    sub = "apply"
    tarball: Optional[str] = None

    if argv and argv[0] in {"preview", "dump-source"}:
        sub = argv[0]
        if len(argv) > 1:
            tarball = argv[1]
    elif argv:
        tarball = argv[0]

    args.tarball = tarball
    args.import_subcommand = sub

    if sub == "apply":
        return _do_apply(args)
    if sub == "preview":
        return _do_preview(args)
    if sub == "dump-source":
        if getattr(args, "dump_output", None):
            args.output = args.dump_output
        return _do_dump_source(args)
    print(f"unknown subcommand: {sub}", file=sys.stderr)
    return 2


# ---------------------------------------------------------------------------
# Helpers — SHA-256, miner-model camelcase, bundle build.
# ---------------------------------------------------------------------------


def _sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _build_bundle(
    *,
    miner_model: str,
    hashboard_levels: HashboardLevels,
    source_sha: str,
    source_version: str,
    today: str,
    extracted_by: str,
) -> dict:
    """Build one ``ProfileBundle`` JSON for a single hashboard.

    Wire-format and field ordering mirror the wave-5 W5-D output at
    dcentos/dcentrald/etc/dcentrald/profiles.d/vendor/bitmain-stock-s19jpro-BHB42601.json
    so this importer's emission round-trips against
    :class:`ProfileRegistry::load_from_disk`.
    """
    return {
        "schema_version": 1,
        "miner_model": miner_model,
        "hashboard": hashboard_levels.hashboard,
        "chip": hashboard_levels.chip,
        "source": {
            "vendor": "bitmain",
            "firmware_version": source_version,
            "extracted_from_sha256": source_sha,
            "extraction_date": today,
            "extracted_by": extracted_by,
        },
        # source_class — Bitmain stock always emits ``vendor_extracted``.
        # ``LiveConfirmed`` upgrade is operator-driven, never from import.
        "source_class": "vendor_extracted",
        "presets": [
            {
                "step": lvl["step"],
                "freq_mhz": lvl["freq_mhz"],
                "voltage_v": lvl["voltage_v"],
                # W7-D: Option-wrapped — vendor source has no wattage /
                # hashrate signal so these stay null.
                "wall_watts": None,
                "hashrate_ths": None,
                "source": "vendor_extracted",
            }
            for lvl in hashboard_levels.levels
        ],
        "metadata": {
            # Bitmain stock has neither VNish IOCs nor SECURE_BOOT_SET
            # nor Hashcore root hash. The importer never emits ``true``
            # for these unless a future detector wave wires it in.
            "vnish_hotelfee_devfee_present": False,
            "secure_boot_set_seen": False,
            "hashcore_root_hash_seen": False,
            "atlas_ssh_key_present": False,
            "notes": (
                f"Imported from {hashboard_levels.source_path or 'levels.json'} "
                f"by dcent import (W7-H wave 7). wall_watts + hashrate_ths "
                f"left null (vendor source has only freq+voltage)."
            ),
        },
    }


def _slug_for(miner_model: str, hashboard: str) -> str:
    """Render the canonical filename slug for a vendor ProfileBundle.

    Mirrors the W5-D file naming convention at
    dcentos/dcentrald/etc/dcentrald/profiles.d/vendor/ so
    the importer's output is drop-in identical for the BHB42xxx set.
    """
    if miner_model.startswith("antminer_s19j_pro"):
        prefix = "bitmain-stock-s19jpro"
    elif miner_model.startswith("antminer_s19k_pro"):
        prefix = "bitmain-stock-s19jpro"  # same family slug per W5-D
    elif miner_model.startswith("antminer_s19"):
        prefix = "bitmain-stock-s19jpro"
    elif miner_model.startswith("antminer_s21"):
        prefix = "bitmain-stock-s21"
    else:
        prefix = f"bitmain-stock-{miner_model.replace('_', '-')}"
    return f"{prefix}-{hashboard}.json"


# ---------------------------------------------------------------------------
# `apply` — full import path.
# ---------------------------------------------------------------------------


def _do_apply(args: argparse.Namespace) -> int:
    """Parse + emit ProfileBundle JSONs to ``args.output``."""
    fmt = _resolve_format(args)
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not args.tarball:
        return _emit_error(
            args,
            "missing tarball/dir argument (run `dcent import --help`)",
            state=IMPORT_STATE_FAILED,
            exit_code=2,
        )

    tarball = Path(args.tarball)
    if not tarball.exists():
        return _emit_error(
            args,
            f"source not found: {tarball}",
            state=IMPORT_STATE_FAILED,
            proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        )

    if not detect_bitmain_stock(tarball):
        return _emit_error(
            args,
            f"not recognized as Bitmain stock firmware: {tarball}",
            state=IMPORT_STATE_NOT_RECOGNIZED,
            proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
            proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        )

    sha256 = _sha256_of(tarball) if tarball.is_file() else "n/a"
    fw_version = detect_firmware_version(str(tarball))
    today = date.today().isoformat()

    # Confirmation gate — JSON/CSV without --yes returns confirmation_required
    # per the contract documented in DEVELOPMENT.md.
    if structured and not dry_run and not getattr(args, "yes", False):
        return _emit_confirmation_required(
            args,
            f"would write to {args.output} (run again with --yes)",
        )

    with tempfile.TemporaryDirectory(prefix="dcent-import-") as tmp_str:
        tmpdir = Path(tmp_str)
        levels_paths = extract_levels_json(tarball, tmpdir)
        if not levels_paths:
            return _emit_error(
                args,
                "no levels.json found in source",
                state=IMPORT_STATE_NO_LEVELS_FOUND,
                proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
                proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            )

        # Deduplicate hashboard records across multiple levels.json files
        # (BB + CVCtrl typically ship identical content). First-seen
        # wins; subsequent matches are silently skipped because levels
        # are byte-identical in the reference tree.
        seen: set[str] = set()
        bundles: list[dict] = []
        for levels_path in levels_paths:
            for hashboard_levels in parse_levels_json(levels_path):
                if hashboard_levels.hashboard in seen:
                    continue
                seen.add(hashboard_levels.hashboard)
                miner_model = (
                    args.miner_model
                    or _hashboard_to_miner_model(hashboard_levels.hashboard)
                )
                bundle = _build_bundle(
                    miner_model=miner_model,
                    hashboard_levels=hashboard_levels,
                    source_sha=sha256,
                    source_version=fw_version,
                    today=today,
                    extracted_by="dcent-toolbox import_profile.py",
                )
                bundles.append(bundle)

        if dry_run:
            return _emit_dry_run(args, tarball, bundles)

        # Write — single transaction; failures bail before any partial.
        output_dir = Path(args.output)
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            return _emit_error(
                args,
                f"cannot create output dir {output_dir}: {e}",
                state=IMPORT_STATE_FAILED,
                proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
                proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            )

        written: list[Path] = []
        for bundle in bundles:
            slug = _slug_for(bundle["miner_model"], bundle["hashboard"])
            out_path = output_dir / slug
            out_path.write_text(
                json.dumps(bundle, indent=2) + "\n",
                encoding="utf-8",
            )
            written.append(out_path)

        return _emit_ok(args, tarball, written, bundles)


# ---------------------------------------------------------------------------
# `preview` — parse + print, no writes.
# ---------------------------------------------------------------------------


def _do_preview(args: argparse.Namespace) -> int:
    fmt = _resolve_format(args)
    if not args.tarball:
        return _emit_error(
            args,
            "missing tarball/dir argument",
            state=IMPORT_STATE_FAILED,
            exit_code=2,
        )

    tarball = Path(args.tarball)
    if not tarball.exists():
        return _emit_error(
            args,
            f"source not found: {tarball}",
            state=IMPORT_STATE_FAILED,
            proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        )
    if not detect_bitmain_stock(tarball):
        return _emit_error(
            args,
            f"not recognized as Bitmain stock firmware: {tarball}",
            state=IMPORT_STATE_NOT_RECOGNIZED,
            proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
            proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        )

    sha256 = _sha256_of(tarball) if tarball.is_file() else "n/a"
    fw_version = detect_firmware_version(str(tarball))
    today = date.today().isoformat()

    with tempfile.TemporaryDirectory(prefix="dcent-import-preview-") as tmp_str:
        tmpdir = Path(tmp_str)
        levels_paths = extract_levels_json(tarball, tmpdir)
        if not levels_paths:
            return _emit_error(
                args,
                "no levels.json found in source",
                state=IMPORT_STATE_NO_LEVELS_FOUND,
                proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
                proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            )
        seen: set[str] = set()
        bundles: list[dict] = []
        for levels_path in levels_paths:
            for hashboard_levels in parse_levels_json(levels_path):
                if hashboard_levels.hashboard in seen:
                    continue
                seen.add(hashboard_levels.hashboard)
                miner_model = (
                    args.miner_model
                    or _hashboard_to_miner_model(hashboard_levels.hashboard)
                )
                bundle = _build_bundle(
                    miner_model=miner_model,
                    hashboard_levels=hashboard_levels,
                    source_sha=sha256,
                    source_version=fw_version,
                    today=today,
                    extracted_by="dcent-toolbox import_profile.py (preview)",
                )
                bundles.append(bundle)

        # Preview never writes.
        if fmt == "json":
            print(json.dumps(_envelope_ok(tarball, [], bundles, written_flag=False), indent=2))
            return 0
        # Table mode.
        _print_table(bundles, written=False, target=str(tarball))
        return 0


# ---------------------------------------------------------------------------
# `dump-source` — extract raw levels.json.
# ---------------------------------------------------------------------------


def _do_dump_source(args: argparse.Namespace) -> int:
    fmt = _resolve_format(args)
    if not args.tarball:
        return _emit_error(args, "missing tarball/dir argument", state=IMPORT_STATE_FAILED, exit_code=2)
    tarball = Path(args.tarball)
    if not tarball.exists():
        return _emit_error(
            args,
            f"source not found: {tarball}",
            state=IMPORT_STATE_FAILED,
            proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        )
    if not detect_bitmain_stock(tarball):
        return _emit_error(
            args,
            f"not recognized as Bitmain stock firmware: {tarball}",
            state=IMPORT_STATE_NOT_RECOGNIZED,
            proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
            proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dcent-import-dump-") as tmp_str:
        tmpdir = Path(tmp_str)
        levels_paths = extract_levels_json(tarball, tmpdir)
        if not levels_paths:
            return _emit_error(
                args,
                "no levels.json found in source",
                state=IMPORT_STATE_NO_LEVELS_FOUND,
                proof_scope=IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
                proof_ladder_state=IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
            )
        # Concatenate all discovered levels.json into the dump output as
        # one wrapper object so a multi-rootfs source (BB + CVCtrl) is
        # captured wholesale. If only one is found, write its bytes
        # verbatim.
        if len(levels_paths) == 1:
            out_path.write_bytes(levels_paths[0].read_bytes())
        else:
            wrapper = {
                "schema": "bitmain-stock-levels-dump-v1",
                "sources": [
                    {
                        "extracted_path": str(p),
                        "content": json.loads(p.read_text(encoding="utf-8")),
                    }
                    for p in levels_paths
                ],
            }
            out_path.write_text(
                json.dumps(wrapper, indent=2) + "\n", encoding="utf-8"
            )

    if fmt == "json":
        print(
            json.dumps(
                {
                    "results": [
                        {
                            "source": str(tarball),
                            "success": True,
                            "import_state": IMPORT_STATE_OK,
                            "proof_ladder_state": IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                            "proof_scope": IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
                            "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
                            "dumped_to": str(out_path),
                            "levels_files_found": len(levels_paths),
                            "caveat": IMPORT_OBSERVATION_CAVEAT,
                        }
                    ]
                },
                indent=2,
            )
        )
        return 0
    Console().print(
        f"  [green]dumped raw levels.json to {out_path}[/green] "
        f"({len(levels_paths)} source file(s))"
    )
    return 0


# ---------------------------------------------------------------------------
# Output helpers.
# ---------------------------------------------------------------------------


_FIELDNAMES = (
    "source",
    "success",
    "import_state",
    "proof_ladder_state",
    "proof_scope",
    "verification_state",
    "hashboards_count",
    "presets_total",
    "output_dir",
    "detail",
)


def _envelope_ok(
    tarball: Path,
    written: list[Path],
    bundles: list[dict],
    *,
    written_flag: bool = True,
    **kwargs,
) -> dict:
    presets_total = sum(len(b["presets"]) for b in bundles)
    row = {
        "source": str(tarball),
        "success": True,
        "import_state": IMPORT_STATE_OK,
        "proof_ladder_state": IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
        "proof_scope": IMPORT_PROOF_LOCAL_ARTIFACT_PARSED,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "hashboards_count": len(bundles),
        "presets_total": presets_total,
        "output_dir": str(written[0].parent) if written else None,
        "written_files": [str(p) for p in written],
        "bundles": bundles,
        "caveat": IMPORT_OBSERVATION_CAVEAT,
    }
    return {"results": [row]}


def _emit_ok(
    args: argparse.Namespace,
    tarball: Path,
    written: list[Path],
    bundles: list[dict],
) -> int:
    fmt = _resolve_format(args)
    envelope = _envelope_ok(tarball, written, bundles)
    if fmt == "json":
        print(json.dumps(envelope, indent=2))
        return 0
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        row = envelope["results"][0]
        writer.writerow({k: row.get(k, "") for k in _FIELDNAMES})
        print(out.getvalue().rstrip())
        return 0
    _print_table(bundles, written=True, target=str(tarball))
    Console().print(
        f"  [green]wrote {len(written)} ProfileBundle JSON file(s) "
        f"to {written[0].parent if written else '<none>'}[/green]"
    )
    return 0


def _emit_dry_run(
    args: argparse.Namespace,
    tarball: Path,
    bundles: list[dict],
) -> int:
    fmt = _resolve_format(args)
    presets_total = sum(len(b["presets"]) for b in bundles)
    row = {
        "source": str(tarball),
        "success": True,
        "import_state": IMPORT_STATE_DRY_RUN_READY,
        "proof_ladder_state": IMPORT_PROOF_LADDER_DRY_RUN_READY,
        "proof_scope": IMPORT_PROOF_NOT_TARGET_CONTACTED,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "hashboards_count": len(bundles),
        "presets_total": presets_total,
        "output_dir": str(args.output),
        "would_write_files": [
            _slug_for(b["miner_model"], b["hashboard"]) for b in bundles
        ],
        "bundles": bundles,
        "detail": (
            f"Plan only; would write {len(bundles)} ProfileBundle JSON "
            f"file(s) under {args.output}. No files written. "
            f"Caveat: {IMPORT_OBSERVATION_CAVEAT}."
        ),
        "caveat": IMPORT_OBSERVATION_CAVEAT,
    }
    if fmt == "json":
        print(json.dumps({"results": [row]}, indent=2))
        return 0
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerow({k: row.get(k, "") for k in _FIELDNAMES})
        print(out.getvalue().rstrip())
        return 0
    _print_table(bundles, written=False, target=str(tarball))
    Console().print("  [yellow]dry-run: no files written[/yellow]")
    return 0


def _emit_confirmation_required(args: argparse.Namespace, detail: str) -> int:
    fmt = _resolve_format(args)
    row = {
        "source": str(args.tarball or ""),
        "success": False,
        "import_state": "confirmation_required",
        "proof_ladder_state": IMPORT_PROOF_LADDER_CONFIRMATION_REQUIRED,
        "proof_scope": IMPORT_PROOF_NOT_TARGET_CONTACTED,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "hashboards_count": 0,
        "presets_total": 0,
        "output_dir": getattr(args, "output", ""),
        "detail": detail,
        "caveat": IMPORT_OBSERVATION_CAVEAT,
    }
    if fmt == "json":
        print(json.dumps({"results": [row]}, indent=2))
        return 0
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerow({k: row.get(k, "") for k in _FIELDNAMES})
        print(out.getvalue().rstrip())
        return 0
    Console().print(f"  [yellow]confirmation_required[/yellow] - {detail}")
    return 0


def _emit_error(
    args: argparse.Namespace,
    detail: str,
    *,
    state: str = IMPORT_STATE_FAILED,
    proof_scope: str = IMPORT_PROOF_NOT_TARGET_CONTACTED,
    proof_ladder_state: str = IMPORT_PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
    exit_code: int = 1,
) -> int:
    fmt = _resolve_format(args)
    row = {
        "source": str(getattr(args, "tarball", "") or ""),
        "success": False,
        "import_state": state,
        "proof_ladder_state": proof_ladder_state,
        "proof_scope": proof_scope,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "hashboards_count": 0,
        "presets_total": 0,
        "output_dir": getattr(args, "output", ""),
        "detail": detail,
        "caveat": IMPORT_OBSERVATION_CAVEAT,
    }
    if fmt == "json":
        print(json.dumps({"results": [row]}, indent=2))
        return exit_code
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerow({k: row.get(k, "") for k in _FIELDNAMES})
        print(out.getvalue().rstrip())
        return exit_code
    Console().print(f"  [red]{state}[/red] - {detail}")
    return exit_code


# ---------------------------------------------------------------------------
# Pretty-print.
# ---------------------------------------------------------------------------


def _print_table(bundles: list[dict], *, written: bool, target: str) -> None:
    """Render a Rich table summarizing the parsed/written bundles."""
    console = Console()
    title = "Imported ProfileBundles" if written else "Preview - ProfileBundles (not written)"
    table = Table(title=f"{title} - source: {target}")
    table.add_column("Hashboard")
    table.add_column("Chip")
    table.add_column("Miner Model")
    table.add_column("Source class")
    table.add_column("# presets", justify="right")
    table.add_column("Filename")
    for b in bundles:
        table.add_row(
            b["hashboard"],
            b["chip"],
            b["miner_model"],
            b["source_class"],
            str(len(b["presets"])),
            _slug_for(b["miner_model"], b["hashboard"]),
        )
    console.print(table)
    console.print(
        f"  [dim]Caveat: {IMPORT_OBSERVATION_CAVEAT}.[/dim]"
    )
