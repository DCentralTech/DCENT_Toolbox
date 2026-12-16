# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent nano3-recovery`` — build, compose, inspect, import (gap G4).

The CLI surface of the Nano 3 recovery-payload medium writer
(:mod:`dcent_toolbox.core.nano3_recovery_medium_writer`):

- ``plan``    — pure composition plan from an inputs directory + bindings
                record; nothing is written.
- ``build``   — compose the recovery medium image + hash manifest as NEW
                regular host files (exclusive-create; device paths refused).
- ``inspect`` — re-verify an existing medium image (+ manifest) end to end.
- ``import``  — verify a medium set and extract the seven role artifacts
                (rollback kdimg, READ_LBA loader, tools, keys) for the
                separately-gated K230 KBURN device path.

No command here contacts a device, opens a block device, or writes physical
media; the two-medium fixture receipt flow stays with its own verifiers.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rich.console import Console

from dcent_toolbox.core.nano3_recovery_medium_writer import (
    NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX,
    NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES,
    Nano3RecoveryMediumWriterError,
    compose_nano3_recovery_medium,
    import_nano3_recovery_medium,
    inspect_nano3_recovery_medium,
    load_nano3_recovery_inputs,
    nano3_recovery_expected_bindings_from_record,
    plan_nano3_recovery_medium,
)

_FACTS = {
    "board_target": "nano3",
    "device_contact": "none",
    "block_device_write": "none",
    "device_write_authority": False,
    "physical_medium_written": False,
    "physical_flush_proven": False,
    "physical_readback_proven": False,
    "authorizes_device_contact": False,
    "authorizes_mutation": False,
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "nano3-recovery",
        help="Compose/inspect/import the Nano 3 recovery-payload medium (host files only)",
        description=(
            "The Nano 3 recovery medium writer + importer (round-5 gap G4): "
            "composes the hash-bounded recovery-payload medium image "
            "(rollback kdimg + pinned READ_LBA loader + recovery tool + "
            "instructions + authority keys + blank receipt-journal "
            "reservation) as regular host files, and imports a composed set "
            "back for the separately-gated K230 KBURN device path. Never "
            "opens a block device, never contacts a miner, never writes "
            "physical media; the fixture-latched two-medium receipt flow "
            "stays with its own verifiers (bench-gated)."
        ),
        epilog=(
            "Examples:\n"
            "  dcent nano3-recovery plan --bindings bindings.json --input-dir inputs/\n"
            "  dcent nano3-recovery build --bindings bindings.json --input-dir inputs/ \\\n"
            "      --output nano3-recovery-medium.img\n"
            "  dcent nano3-recovery inspect --image nano3-recovery-medium.img\n"
            "  dcent nano3-recovery import --image nano3-recovery-medium.img \\\n"
            "      --output-dir extracted/\n\n"
            "Support DCENT development: https://d-central.tech/fund/"
        ),
    )
    modes = parser.add_subparsers(dest="nano3_recovery_mode", required=True)

    plan = modes.add_parser("plan", help="Pure composition plan; nothing is written")
    _add_inputs_arguments(plan)

    build = modes.add_parser(
        "build", help="Compose the medium image + manifest as new host files"
    )
    _add_inputs_arguments(build)
    build.add_argument(
        "--output",
        required=True,
        type=Path,
        help="New regular image path (a .manifest.json is written next to it)",
    )

    inspect = modes.add_parser(
        "inspect", help="Re-verify an existing medium image + manifest"
    )
    inspect.add_argument("--image", required=True, type=Path, help="Medium image path")
    inspect.add_argument(
        "--manifest",
        type=Path,
        help=(
            "Manifest path (default: <image>" + NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX
            + "). The prefix facts and binding record are taken from it."
        ),
    )
    inspect.add_argument(
        "--bindings",
        type=Path,
        help=(
            "Bindings record to verify against (default: the manifest's own "
            "record, explicitly reported as bindings_source)"
        ),
    )

    do_import = modes.add_parser(
        "import",
        help="Verify a medium set and extract the rail artifacts (host files)",
    )
    do_import.add_argument("--image", required=True, type=Path, help="Medium image path")
    do_import.add_argument(
        "--manifest",
        type=Path,
        help="Manifest path (default: <image>" + NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX + ")",
    )
    do_import.add_argument(
        "--output-dir",
        required=True,
        type=Path,
        help="Existing directory to receive the extracted role artifacts",
    )
    do_import.add_argument(
        "--bindings",
        type=Path,
        help="Bindings record to verify against (default: the manifest's own record)",
    )

    parser.set_defaults(func=run)


def _add_inputs_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--bindings",
        required=True,
        type=Path,
        help=(
            "Bindings record JSON (dcent.nano3.recovery-bindings-record.v1) — "
            "the release-authored expected-bindings document"
        ),
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help=(
            "Directory holding the seven role files named by the bindings "
            "(rollback kdimg, loader, recovery tool, instructions, three "
            "Ed25519 public keys)"
        ),
    )
    parser.add_argument(
        "--journal-size",
        type=int,
        default=NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES,
        help=(
            "Receipt-journal reservation bytes (aligned; default "
            f"{NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES})"
        ),
    )


def _load_bindings_record(path: Path) -> object:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise Nano3RecoveryMediumWriterError(
            f"cannot read bindings record {path}: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise Nano3RecoveryMediumWriterError(
            f"bindings record {path} is not valid JSON: {exc}"
        ) from exc
    return nano3_recovery_expected_bindings_from_record(raw)


def _load_manifest_document(path: Path) -> dict:
    """ADV-S19-13: a null/list manifest JSON raised TypeError past the CLI's
    except tuple — parse through a checked loader that refuses every
    non-object shape as the typed envelope error."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise Nano3RecoveryMediumWriterError(
            f"cannot read medium manifest {path}: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise Nano3RecoveryMediumWriterError(
            f"medium manifest {path} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise Nano3RecoveryMediumWriterError(
            f"medium manifest {path} is not a JSON object — refusing"
        )
    return document


def _medium_manifest_path(args: argparse.Namespace) -> Path:
    explicit = getattr(args, "manifest", None)
    if explicit is not None:
        return Path(explicit)
    return Path(str(args.image) + NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX)


def _emit(result: dict, args: argparse.Namespace) -> int:
    if getattr(args, "output_format", "table") == "json":
        print(json.dumps(result, indent=2))
        return 2 if result.get("state") == "refused" else 0
    console = Console()
    state = result.get("state", "?")
    color = "green" if state in {"planned", "composed", "inspected", "imported"} else "red"
    console.print(f"[{color}]nano3-recovery: {state}[/{color}]")
    for key in (
        "image_path", "manifest_path", "output_dir", "image_bytes", "image_sha256",
        "bindings_source",
    ):
        if key in result:
            console.print(f"  {key}: {result[key]}")
    prefix = result.get("immutable_prefix")
    if isinstance(prefix, dict):
        console.print(
            f"  immutable prefix: {prefix['size_bytes']} bytes, journal "
            f"{prefix['receipt_journal_size_bytes']} bytes "
            f"({prefix['receipt_journal_status']})"
        )
    floor = result.get("capsule_medium_floor")
    if isinstance(floor, dict):
        console.print(
            f"  capsule medium floor ({floor['minimum_image_bytes']} bytes): "
            f"{'met' if floor['met'] else 'not met (receipt admission needs it)'}"
        )
    rail = result.get("rail_consumption")
    if isinstance(rail, dict) and "rollback" in rail:
        rollback = rail["rollback"]
        console.print(
            f"  rail join (pure plan): {rail['model']} profile "
            f"{rollback['execution_profile']}, partitions "
            + ", ".join(rollback["partitions"])
        )
    for row in result.get("entries", result.get("extracted", [])):
        if isinstance(row, dict) and {"role", "filename", "size_bytes"} <= set(row):
            console.print(
                f"  entry {row['role']:<20} {row['filename']} "
                f"({row['size_bytes']} bytes)"
            )
    if result.get("error"):
        console.print(f"  [red]{result['error']}[/red]")
    for refusal in result.get("refusals", []):
        console.print(f"  [yellow]refusal:[/yellow] {refusal}")
    console.print("  device contact: none; block-device write: none")
    return 2 if state == "refused" else 0


def _refused(error: Exception) -> dict:
    return {
        "state": "refused",
        "error": str(error),
        **_FACTS,
        "refusals": [str(error)],
    }


def run(args: argparse.Namespace) -> int:
    mode = args.nano3_recovery_mode
    try:
        if mode == "plan":
            bindings = _load_bindings_record(args.bindings)
            inputs = load_nano3_recovery_inputs(args.input_dir, bindings)
            plan = plan_nano3_recovery_medium(
                inputs,
                expected_bindings=bindings,
                receipt_journal_size_bytes=args.journal_size,
            )
            result = {
                "state": "planned",
                "image_bytes": plan.medium_image_size_bytes,
                "image_sha256": plan.medium_image_sha256,
                "immutable_prefix": {
                    "size_bytes": plan.built.immutable_payload_prefix_size_bytes,
                    "sha256": plan.built.immutable_payload_prefix_sha256,
                    "receipt_journal_offset": plan.built.receipt_journal_offset,
                    "receipt_journal_size_bytes": plan.built.receipt_journal_size_bytes,
                    "receipt_journal_status": "blank-unverified-reservation",
                    "receipt_journal_hash_scope": "excluded-opaque-unverified",
                },
                "entries": [
                    {
                        "role": entry.role,
                        "filename": entry.filename,
                        "offset": entry.offset,
                        "size_bytes": entry.size_bytes,
                        "sha256": entry.sha256,
                    }
                    for entry in plan.built.entries
                ],
                "capsule_medium_floor": {
                    "minimum_image_bytes": plan.capsule_medium_floor_bytes,
                    "met": plan.meets_capsule_medium_floor,
                },
                **_FACTS,
                "refusals": list(plan.refusals),
            }
        elif mode == "build":
            bindings = _load_bindings_record(args.bindings)
            inputs = load_nano3_recovery_inputs(args.input_dir, bindings)
            result = compose_nano3_recovery_medium(
                inputs,
                args.output,
                expected_bindings=bindings,
                receipt_journal_size_bytes=args.journal_size,
            )
        elif mode == "inspect":
            manifest = _medium_manifest_path(args)
            document = _load_manifest_document(manifest)
            bindings_argument = getattr(args, "bindings", None)
            if bindings_argument is not None:
                bindings = _load_bindings_record(Path(bindings_argument))
                source = "caller-owned-record"
            else:
                bindings = nano3_recovery_expected_bindings_from_record(
                    document["expected_bindings"]
                )
                source = "manifest-record"
            result = inspect_nano3_recovery_medium(
                args.image,
                expected_bindings=bindings,
                expected_prefix_size_bytes=document["immutable_prefix"]["size_bytes"],
                expected_prefix_sha256=document["immutable_prefix"]["sha256"],
                manifest_path=manifest,
            )
            result["bindings_source"] = source
        else:  # import
            manifest = _medium_manifest_path(args)
            bindings_argument = getattr(args, "bindings", None)
            if bindings_argument is None:
                # ADV-S19-11: import EXTRACTS artifacts — trusting the
                # medium's own manifest bindings would let an attacker-
                # crafted image+manifest pair self-verify. The caller-owned
                # expected-bindings record is REQUIRED here.
                raise Nano3RecoveryMediumWriterError(
                    "import requires --bindings (the caller-owned "
                    "expected-bindings record) — the medium's own manifest "
                    "is not a trust anchor for extraction"
                )
            bindings = _load_bindings_record(Path(bindings_argument))
            source = "caller-owned-record"
            result = import_nano3_recovery_medium(
                args.image,
                manifest,
                args.output_dir,
                expected_bindings=bindings,
                bindings_source=source,
            )
    except (Nano3RecoveryMediumWriterError, OSError, ValueError, KeyError) as error:
        result = _refused(error)
    return _emit(result, args)


__all__ = ["register", "run"]
