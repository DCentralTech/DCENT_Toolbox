# SPDX-License-Identifier: GPL-3.0-only
"""Owner stock restore with explicit host-key and retained transaction paths.

source-import assembles existing install-time bytes with their recorded hashes.
execute backs up and restores; resume/rollback retain the same workspace after
interruption. No action reboots. confirm-boot independently observes a new boot.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from dcent_toolbox.core import stock_revert_transaction as tx
from dcent_toolbox.core.stock_revert_ssh import (
    ParamikoStockRevertAdapter, StockRevertSshConfig, parse_environment,
)


def add_arguments(parser):
    parser.add_argument("action", choices=("source-import", "source-import-s9", "source-check", "prepare", "execute", "resume", "rollback", "confirm-boot"))
    parser.add_argument("--source", type=Path, help="saved source/v1 directory")
    parser.add_argument("--workspace", type=Path, help="retained transaction directory; never replace it on resume")
    parser.add_argument("--host", help="one exact miner IP")
    parser.add_argument("--known-hosts", type=Path, help="owner-verified SSH known_hosts file")
    parser.add_argument("--host-key-sha256", help="independently verified SHA256 of raw SSH server key")
    parser.add_argument("--identity-file", type=Path, help="install-time exact unit identity JSON (source-import only)")
    parser.add_argument("--family", choices=tuple(f.key for f in tx.FAMILY_LAYOUTS))
    parser.add_argument("--raw-window", action="append", default=[], metavar="MTD:SHA256:PATH")
    parser.add_argument("--stock-env", type=Path, help="saved complete fw_printenv output")
    parser.add_argument("--stock-fingerprint", type=Path, help="saved /etc/os-release bytes from this stock install")
    parser.add_argument("--private-key", type=Path, help="explicit root SSH private key; password may use DCENT_STOCK_REVERT_PASSWORD")
    parser.add_argument("--yes", action="store_true", help="confirm the selected persistent restore/rollback operation")
    parser.add_argument("--require-board-target", choices=("am1-s9",), help=argparse.SUPPRESS)


def _source_import(args):
    if not all((args.source, args.family, args.identity_file, args.stock_env, args.stock_fingerprint)):
        raise tx.RevertTransactionError("source-import requires source/family/identity/stock-env/stock-fingerprint")
    family = next(item for item in tx.FAMILY_LAYOUTS if item.key == args.family)
    if args.require_board_target and args.require_board_target not in family.board_targets:
        raise tx.RevertTransactionError("entry point target differs from source family")
    unit = json.loads(tx._read_file(args.identity_file, 65536))
    if (not isinstance(unit, dict) or unit.get("board_target") not in family.board_targets
            or any(not unit.get(key) for key in ("model", "compatible", "mac"))):
        raise tx.RevertTransactionError("install-time exact unit identity required")
    images = {}
    s9_original = args.action == "source-import-s9"
    if family.key == tx.AM1_S9_10MTD.key and not s9_original:
        raise tx.RevertTransactionError("S9 needs source-import-s9 and the full original three-partition backup")
    if s9_original and family.key != tx.AM1_S9_10MTD.key:
        raise tx.RevertTransactionError("S9 original import cannot be relabelled onto a sibling")
    from dcent_toolbox.core.s9_stock_restore import ORIGINAL_ROWS, build_s9_stock_source
    for entry in args.raw_window:
        part, digest, path = entry.split(":", 2)
        if not part.isdigit() or int(part) in images:
            raise tx.RevertTransactionError("ambiguous source window")
        part = int(part)
        permitted = {0, 1, 2} if s9_original else {number for number, _ in family.windows}
        if part not in permitted:
            raise tx.RevertTransactionError("raw source is outside family windows")
        size = ORIGINAL_ROWS[part][1] if s9_original else family.rows[part].size
        raw = tx._read_file(Path(path), size)
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
            raise tx.RevertTransactionError("raw backup size/SHA-256 differs from saved source")
        images[part] = tx.SparseImage.from_bytes(raw)
    environment = parse_environment(tx._read_file(args.stock_env, 65536).decode())
    fingerprint = tx._read_file(args.stock_fingerprint, 65536).decode().rstrip("\n\x00")
    if not fingerprint:
        raise tx.RevertTransactionError("empty stock fingerprint")
    source = tx.build_stock_restore_source(family_key=family.key, unit=unit, images=images,
        stock_env=tuple(environment.items()), expected_stock_fingerprint=fingerprint)
    if s9_original:
        source = build_s9_stock_source(original=images, unit=unit, expected_stock_fingerprint=fingerprint)
        if dict(source.stock_env) != environment:
            raise tx.RevertTransactionError("saved stock text environment differs from original NAND CRC record")
    tx.save_stock_restore_source(source, args.source)
    return {"state": "stock_source_retained", "source": str(args.source),
            "source_sha256": source.manifest_sha256, "device_contact": "none"}


def run(args, *, adapter_factory=ParamikoStockRevertAdapter):
    if args.action in ("source-import", "source-import-s9"):
        return _source_import(args)
    source = tx.load_stock_restore_source(args.source) if args.source else None
    if source is not None and args.require_board_target and source.unit.get("board_target") != args.require_board_target:
        raise tx.RevertTransactionError("entry point target differs from saved source")
    if args.action == "source-check":
        if source is None:
            raise tx.RevertTransactionError("--source is required")
        return {"state": "stock_source_verified", "source_sha256": source.manifest_sha256,
                "family": source.family_key, "device_contact": "none"}
    if not all((args.workspace, args.host, args.known_hosts, args.host_key_sha256)):
        raise tx.RevertTransactionError("workspace, exact host, known-hosts and host-key-sha256 are required")
    if args.action in ("execute", "resume", "rollback") and not args.yes:
        raise tx.RevertTransactionError("persistent operation requires --yes before target contact")
    if args.action in ("prepare", "execute"):
        if source is None:
            raise tx.RevertTransactionError("--source is required before target contact")
        unit = dict(source.unit)
        source_manifest = source.manifest()
        stock_transition = False
    else:
        prepared = tx._load_prepared(args.workspace)
        unit = dict(prepared["identity"])
        source_manifest = prepared["source_manifest"]
        stock_transition = any(state.endswith("env_flip_started") for state in tx.Journal(args.workspace).states())
    if args.require_board_target and unit.get("board_target") != args.require_board_target:
        raise tx.RevertTransactionError("entry point target differs from retained transaction")
    config = StockRevertSshConfig(args.host, args.known_hosts, args.host_key_sha256,
        password=os.environ.get("DCENT_STOCK_REVERT_PASSWORD"),
        key_filename=str(args.private_key) if args.private_key else None, expected_identity=unit,
        s9_stock_environment=dict(source_manifest["stock_env"]) if source_manifest["family_key"] == tx.AM1_S9_10MTD.key else None,
        allow_s9_stock_environment=stock_transition)
    with adapter_factory(config) as adapter:
        if args.action == "confirm-boot":
            return tx.confirm_stock_boot(adapter, args.workspace,
                                         observed_fingerprint=adapter.observe_running_firmware())
        observed = adapter.identity()
        family = tx.resolve_family(adapter.proc_mtd_rows())
        tx._identity_gate(unit, adapter, source, family)
        if observed["board_target"] not in family.board_targets:
            raise tx.RevertTransactionError("observed controller/layout mismatch")
        adapter.quiesce()
        if args.action in ("prepare", "execute"):
            prepared = tx.prepare_revert(adapter, source, args.workspace)
            if args.action == "prepare":
                return prepared
            return tx.execute_revert(adapter, args.workspace, confirmed=True)
        if args.action == "resume":
            return tx.resume_revert(adapter, args.workspace, confirmed=True)
        return tx.restore_factory_state(adapter, args.workspace)


def invoke(args):
    try:
        result = run(args)
    except (OSError, ValueError, KeyError) as error:
        mutated = False
        if args.workspace and args.workspace.is_dir():
            try:
                mutated = any(state.endswith("_started") for state in tx.Journal(args.workspace).states())
            except (OSError, ValueError, KeyError):
                mutated = True
        result = {"state": "recovery_required" if mutated or isinstance(error, ConnectionError) else "refused",
                  "error": str(error), "reboot_performed": False,
                  "owner_next_step": "Keep the workspace. Re-establish the same exact unit and use resume; use rollback to restore its before-images."}
        print(json.dumps(result), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("recovery_required", "stock_boot_not_confirmed", "restored_factory_state_after_fault") else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_arguments(parser)
    return invoke(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
