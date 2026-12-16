# SPDX-License-Identifier: GPL-3.0-only
"""Stage an exact held Amlogic stock updater artifact and custody receipt."""

from __future__ import annotations

from contextlib import contextmanager
from functools import partial
from hashlib import sha256
import os
from pathlib import Path
import stat

from dcent_toolbox.bmu.identity import identity_for_header_hash
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.am3_bb_stock_recovery_auth import ROOT_ID as STOCK_ROOT_ID
from dcent_toolbox.core.amlogic_first_install_evidence import _inspect_bmu
from dcent_toolbox.core.amlogic_stock_bmu import verify_rooted_amlogic_bmu
from dcent_toolbox.core import s21_additional_stock as additional
from dcent_toolbox.core import s21_imm_stock as immersion
from dcent_toolbox.core import s21_plus_plus_stock as plus_plus
from dcent_toolbox.core import s21_pro_plus_stock_preview as pro_plus

S23_STOCK_RECOVERY_TARGETS = ("amlogic-s23", "amlogic-u3s23h")
STOCK_RECOVERY_TARGETS = (*S23_STOCK_RECOVERY_TARGETS, pro_plus.TARGET, plus_plus.TARGET, immersion.TARGET,
                          *additional.STOCK_PROFILES)
STOCK_RECOVERY_RELEASES = (*pro_plus.RELEASE_FILENAMES, *plus_plus.RELEASE_FILENAMES, *immersion.RELEASE_FILENAMES,
                           *(profile.release for profile in additional.STOCK_PROFILES.values()))

RECEIPT = "stock-recovery.readback.json"
PENDING_RECEIPT = ".stock-recovery.readback.pending"
MAX_BMU_BYTES = 18 * 1024**2
MAX_RECEIPT_BYTES = 64 * 1024
S23_RECEIPT_SCHEMA = "dcentos.s23-amlogic-stock-recovery-artifact/v1"


def _qualify_source(source, expected_board):
    # Inspection and signature verification both reopen the same held inode.
    held_path = Path(f"/proc/self/fd/{source.fd}")
    observed = _inspect_bmu(held_path)
    ordinary._need(observed.stock_board_target == expected_board,
                   f"local artifact does not match the pinned BMU for {expected_board}")
    ordinary._need(len(observed.artifacts) == 1 and observed.artifacts[0].sha256 == source.sha
                   and observed.artifacts[0].size == source.size,
                   "Pinned BMU inspection differs from the held source")
    subtype, = observed.amlctrl_members
    proof = verify_rooted_amlogic_bmu(held_path, subtype).single_bmu
    ordinary._need(
        proof is not None and proof.chain_ok() and proof.root_key_id == STOCK_ROOT_ID
        and proof.file_size == source.size and proof.size_check_ok
        and proof.file_count_check_ok and proof.miner_type_match is True
        and proof.miner_pem_well_formed and proof.master_signature_verified is True
        and len(proof.components) == 1 and proof.components[0].signature_verified is True,
        "Pinned S23 stock issuer, master and component signatures must verify",
    )
    identity = identity_for_header_hash(proof.miner_type_header_hash)
    ordinary._need(identity is not None and identity.identity == subtype and identity.artifact_sha256 == source.sha,
                   "Signature verification and exact stock identity disagree")
    source.check()
    return _stock_recovery_receipt(
        source, schema=S23_RECEIPT_SCHEMA, board=expected_board,
        subtype=subtype, release=observed.stock_firmware_date, original_name=Path(identity.artifact).name,
        issuer_verified=proof.miner_pem_verified is True, issuer_key_id=proof.root_key_id,
    )


def _stock_recovery_receipt(source, *, schema, board, subtype, release, original_name,
                            issuer_verified, issuer_key_id):
    return {
        "schema": schema,
        "stock_board_target": board,
        "stock_subtype": subtype,
        "stock_firmware_date": release,
        "stock_artifact": {"name": original_name, "bytes": source.size, "sha256": source.sha},
        "package_role": "stock_web_upgrade_operand",
        "embedded_master_signature_verified": True,
        "embedded_component_signature_verified": True,
        "stock_issuer_signature_verified": issuer_verified,
        "matched_issuer_key_id": issuer_key_id,
        "device_admission_verified": False,
        "sd_boot_verified": False,
        "first_install_authorized": False,
        "recovery_authorized": False,
        "persistent_update_authorized": False,
        "device_contact": "none",
        "transfer_performed": False,
    }


def _check_stock_selection(expected_board, expected_release):
    ordinary._need(expected_board in STOCK_RECOVERY_TARGETS,
                   "Select the exact S23 Amlogic stock board or a registered S21-family stock board")
    profile = additional.STOCK_PROFILES.get(expected_board)
    if expected_board == pro_plus.TARGET:
        ordinary._need(expected_release in pro_plus.RELEASE_FILENAMES,
                       "S21 Pro+ requires --expect-stock-release 20261109 or 20260814")
    elif expected_board == plus_plus.TARGET:
        ordinary._need(expected_release == plus_plus.RELEASE,
                       f"S21++ requires --expect-stock-release {plus_plus.RELEASE}")
    elif expected_board == immersion.TARGET:
        ordinary._need(expected_release == immersion.RELEASE,
                       f"S21 Immersion requires --expect-stock-release {immersion.RELEASE}")
    elif profile is not None:
        ordinary._need(expected_release == profile.release,
                       f"{profile.pin.marketing_model_label} requires --expect-stock-release {profile.release}")
    else:
        ordinary._need(expected_release is None,
                       "--expect-stock-release applies only to S21 Pro+, S21++, S21 Immersion, S21+, "
                       "and S21 XP Immersion stock recovery")


def _qualify_stock_source(source, expected_board, expected_release):
    profile = additional.STOCK_PROFILES.get(expected_board)
    if profile is not None:
        proof = additional.inspect_held_stock(source, profile)
        return _stock_recovery_receipt(
            source, schema=profile.receipt_schema, board=profile.target, subtype=profile.subtype,
            release=profile.release, original_name=profile.release_filename,
            issuer_verified=proof.miner_pem_verified is True, issuer_key_id=proof.root_key_id,
        )
    if expected_board in (plus_plus.TARGET, immersion.TARGET):
        if expected_board == plus_plus.TARGET:
            product = plus_plus
            proof = product.inspect_held_s21_plus_plus_stock(source)
            schema = "dcentos.s21-plus-plus-amlogic-stock-recovery-artifact/v1"
        else:
            product = immersion
            proof = product.inspect_held_s21_imm_stock(source)
            schema = "dcentos.s21-immersion-amlogic-stock-recovery-artifact/v1"
        return _stock_recovery_receipt(
            source, schema=schema, board=expected_board, subtype=product.SUBTYPE,
            release=expected_release, original_name=product.RELEASE_FILENAMES[expected_release],
            issuer_verified=proof.miner_pem_verified is True, issuer_key_id=proof.root_key_id,
        )
    if expected_board != pro_plus.TARGET:
        return _qualify_source(source, expected_board)
    observed = pro_plus.inspect_held_s21_pro_plus_stock(source)
    ordinary._need(observed["stock_release"] == expected_release,
                   "S21 Pro+ stock BMU differs from the selected exact release")
    return _stock_recovery_receipt(
        source, schema="dcentos.s21-pro-plus-amlogic-stock-recovery-artifact/v1", board=expected_board,
        subtype=observed["stock_subtype"], release=expected_release, original_name=pro_plus.RELEASE_FILENAMES[expected_release],
        issuer_verified=observed["stock_issuer_signature_verified"], issuer_key_id=observed["stock_issuer_root_id"],
    )


def inspect_amlogic_stock_recovery_source(source, expected_board, expected_release):
    """Inspect an exact stock BMU without creating a recovery directory."""
    _check_stock_selection(expected_board, expected_release)
    ordinary._need(ordinary._backend_available(), "Stock inspection requires the Linux anchored-file backend")
    source = ordinary._canonical(Path(source).expanduser())
    with ordinary._resources() as resources:
        parent = ordinary._Directory(source.parent)
        resources.append(parent)
        original = ordinary._File(parent, source.name, MAX_BMU_BYTES)
        resources.append(original)
        return {**_qualify_stock_source(original, expected_board, expected_release),
                "status": "stock_recovery_artifact_verified", "output_created": False, "full_output_readback": False}


def _commit_receipt(directory, sidecar):
    # An incomplete write stays under the pending name. Publish exclusively
    # only after the BMU, receipt bytes, and containing directories are synced.
    os.link(PENDING_RECEIPT, RECEIPT, src_dir_fd=directory.fd, dst_dir_fd=directory.fd, follow_symlinks=False)
    try:
        named = os.stat(RECEIPT, dir_fd=directory.fd, follow_symlinks=False)
        ordinary._need(os.path.samestat(named, os.fstat(sidecar.fd)), "Stock recovery receipt inode changed")
        os.unlink(PENDING_RECEIPT, dir_fd=directory.fd)
        os.fsync(directory.fd)
    except BaseException as error:
        try:
            named = os.stat(RECEIPT, dir_fd=directory.fd, follow_symlinks=False)
            if os.path.samestat(named, os.fstat(sidecar.fd)):
                os.unlink(RECEIPT, dir_fd=directory.fd)
                os.fsync(directory.fd)
        except FileNotFoundError:
            pass
        except OSError as cleanup:
            raise ordinary.CopyError("Stock recovery receipt could not be removed after failed publication",
                                     {"receipt_may_exist": True, "cleanup_error": str(cleanup)}) from error
        raise


@contextmanager
def _held_pending_receipt_alias(directory, encoded):
    """Check both names left by a stop between receipt link and unlink."""
    directory.check()
    reference = os.open(RECEIPT, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory.fd)
    fds = [reference]
    try:
        receipt = os.fstat(reference)
        expected = ordinary._metadata(receipt)
        ordinary._need(stat.S_ISREG(receipt.st_mode) and receipt.st_uid == os.geteuid()
                       and not receipt.st_mode & 0o077 and receipt.st_nlink == 2
                       and receipt.st_size == len(encoded),
                       "Interrupted receipt must be one owned complete inode with exactly two links")
        fd = os.open(f"/proc/self/fd/{reference}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        fds.append(fd)
        ordinary._need(os.pread(fd, len(encoded) + 1, 0) == encoded,
                       "Interrupted receipt differs from the canonical stock recovery receipt")
        for name in (RECEIPT, PENDING_RECEIPT):
            named = os.stat(name, dir_fd=directory.fd, follow_symlinks=False)
            ordinary._need(ordinary._metadata(named) == expected,
                           "Interrupted receipt names must refer to the same owned inode")
        ordinary._need(ordinary._metadata(os.fstat(fd)) == expected, "Interrupted receipt changed during readback")
        directory.check()
        yield fd, receipt
    finally:
        ordinary._close_fds(fds)


def _recovery_prefixes(directory, original, filename, encoded):
    existing = set(os.listdir(directory.fd))
    already_complete = RECEIPT in existing
    receipt_name = RECEIPT if already_complete else PENDING_RECEIPT
    if existing == {filename, RECEIPT, PENDING_RECEIPT}:
        bmu = ordinary._verified_existing_prefix(directory, filename, original.size, original.sha, original.chunks)
        ordinary._need(bmu.st_size == original.size, "Existing receipt requires the complete exact stock BMU")
        with _held_pending_receipt_alias(directory, encoded) as (_, receipt):
            return {filename: bmu, RECEIPT: receipt}, already_complete, True
    ordinary._need(existing <= {filename, receipt_name}, "Unexpected existing stock recovery filenames")
    inputs = {
        filename: (original.size, original.sha, original.chunks),
        receipt_name: (len(encoded), sha256(encoded).hexdigest(), partial(ordinary._bytes_chunks, encoded)),
    }
    prefixes = {name: ordinary._verified_existing_prefix(directory, name, *inputs[name])
                for name in sorted(existing)}
    if receipt_name in prefixes:
        ordinary._need(filename in prefixes and prefixes[filename].st_size == original.size,
                       "Existing receipt requires the complete exact stock BMU")
    if already_complete:
        ordinary._need(prefixes[RECEIPT].st_size == len(encoded),
                       "Existing published stock recovery receipt must be complete")
    return prefixes, already_complete, False


def _receipt_encodings(receipt):
    data = {**receipt, "full_output_readback": True}
    current = ordinary._encoded(data)
    if (receipt.get("stock_board_target") not in STOCK_RECOVERY_TARGETS
            or receipt.get("stock_issuer_signature_verified") is not True
            or receipt.get("matched_issuer_key_id") != STOCK_ROOT_ID):
        return (current,)
    legacy = ordinary._encoded({**data, "stock_issuer_signature_verified": False, "matched_issuer_key_id": None})
    return current, legacy


def prepare_amlogic_stock_recovery(source, expected_board, output, *, dry_run=False, resume=False,
                                    expected_release=None):
    """Stage the exact opaque BMU or complete its verified local copy."""
    outcome = {"output_created": False, "full_output_readback": False, "output_synced": False}
    try:
        ordinary._need(ordinary._backend_available(), "Stock recovery preparation requires the Linux anchored-file backend")
        import fcntl

        _check_stock_selection(expected_board, expected_release)
        source = ordinary._canonical(Path(source).expanduser())
        output = ordinary._canonical(Path(output).expanduser())
        if resume:
            ordinary._need(output.is_dir(), "Resume requires an existing stock recovery output directory")
        else:
            ordinary._need(not output.exists(), "Select a new stock recovery output directory")
        with ordinary._resources() as resources:
            source_parent = ordinary._Directory(source.parent)
            resources.append(source_parent)
            original = ordinary._File(source_parent, source.name, MAX_BMU_BYTES)
            resources.append(original)
            receipt = _qualify_stock_source(original, expected_board, expected_release)

            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            ordinary._need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                           "Choose an owned output parent without group or world write permission")
            parent.check()
            if dry_run and not resume:
                return {**receipt, "status": "stock_recovery_artifact_verified",
                        "output_directory": str(output), "dry_run": True, **outcome}

            if not resume:
                os.mkdir(output.name, 0o700, dir_fd=parent.fd)
                outcome["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            try:
                fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("Stock recovery output directory is already in use") from error
            filename = receipt["stock_artifact"]["name"]
            encodings = _receipt_encodings(receipt)
            encoded = encodings[0]
            prefixes, already_complete, pending_alias = {}, False, False
            if resume:
                outcome["existing_output_reused"] = True
                for candidate in encodings:
                    try:
                        prefixes, already_complete, pending_alias = _recovery_prefixes(directory, original, filename,
                                                                                      candidate)
                    except ValueError:
                        if candidate is encodings[-1]:
                            raise
                    else:
                        encoded = candidate
                        break
                outcome["already_complete"] = already_complete
                outcome["legacy_issuer_receipt"] = encoded != encodings[0]
                outcome["pending_receipt_alias_found"] = pending_alias
                outcome["retained_prefix_bytes"] = {name: value.st_size for name, value in prefixes.items()}
                if dry_run:
                    original.check()
                    directory.check()
                    return {**receipt, "status": "stock_recovery_artifact_verified",
                            "output_directory": str(output), "dry_run": True, **outcome}

            ordinary._complete_copy_file(directory, filename, original.size, original.chunks, prefixes.get(filename))
            written = ordinary._File(directory, filename, MAX_BMU_BYTES)
            resources.append(written)
            ordinary._need((written.size, written.sha) == (original.size, original.sha),
                           "Complete stock BMU readback differs from the exact source")
            outcome["full_output_readback"] = True
            if pending_alias:
                ordinary._sync_resumed_files((written,), prefixes)
                original.check()
                written.check()
                with _held_pending_receipt_alias(directory, encoded) as (fd, linked):
                    ordinary._need(ordinary._metadata(linked) == ordinary._metadata(prefixes[RECEIPT]),
                                   "Interrupted receipt changed before recovery")
                    os.fsync(fd)
                    os.unlink(PENDING_RECEIPT, dir_fd=directory.fd)
            receipt_name = RECEIPT if already_complete else PENDING_RECEIPT
            receipt_chunks = partial(ordinary._bytes_chunks, encoded)
            ordinary._complete_copy_file(directory, receipt_name, len(encoded), receipt_chunks, prefixes.get(receipt_name))
            sidecar = ordinary._File(directory, receipt_name, MAX_RECEIPT_BYTES)
            resources.append(sidecar)
            ordinary._need(b"".join(sidecar.chunks()) == encoded, "Stock recovery receipt readback differs")
            if resume:
                ordinary._sync_resumed_files((written, sidecar), prefixes)
            os.fsync(directory.fd)
            os.fsync(parent.fd)
            for item in (original, written, sidecar):
                item.check()
            ordinary._need(set(os.listdir(directory.fd)) == {filename, receipt_name},
                           "Stock recovery output directory inventory differs")
            if not already_complete:
                _commit_receipt(directory, sidecar)
            outcome["output_synced"] = True
        return {**receipt, "status": "stock_recovery_artifact_prepared", "prepared": True,
                "output_directory": str(output), "output_artifact": str(output / filename),
                "readback_receipt": str(output / RECEIPT), **outcome}
    except (OSError, ValueError) as error:
        outcome["partial_output_preserved"] = outcome["output_created"] or outcome.get("existing_output_reused", False)
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise ordinary.CopyError(str(error), outcome) from error


def verify_amlogic_stock_recovery(kit, expected_board, *, expected_release=None):
    """Reopen an existing two-file stock recovery kit without writing to it."""
    ordinary._need(ordinary._backend_available(), "Stock recovery verification requires the Linux anchored-file backend")
    _check_stock_selection(expected_board, expected_release)
    kit = ordinary._canonical(Path(kit).expanduser())
    with ordinary._resources() as resources:
        directory = ordinary._Directory(kit)
        resources.append(directory)
        names = set(os.listdir(directory.fd))
        ordinary._need(len(names) == 2 and RECEIPT in names,
                       "Stock recovery kit must contain one BMU and its published readback receipt")
        filename, = names - {RECEIPT}
        ordinary._need(filename.endswith(".bmu"), "Stock recovery kit must contain one BMU")
        artifact = ordinary._File(directory, filename, MAX_BMU_BYTES)
        resources.append(artifact)
        receipt = _qualify_stock_source(artifact, expected_board, expected_release)
        ordinary._need(filename == receipt["stock_artifact"]["name"],
                       "Keep the original stock BMU filename inside the recovery kit")
        sidecar = ordinary._File(directory, RECEIPT, MAX_RECEIPT_BYTES)
        resources.append(sidecar)
        encodings = _receipt_encodings(receipt)
        contents = b"".join(sidecar.chunks())
        ordinary._need(contents in encodings,
                       "Stock recovery receipt differs from the independently verified BMU and readback record")
        for item in (artifact, sidecar):
            item.check()
        ordinary._need(set(os.listdir(directory.fd)) == names, "Stock recovery kit inventory changed during verification")
        directory.check()
        return {**receipt, "status": "stock_recovery_kit_verified", "full_output_readback": True,
                "verified_artifact": str(artifact.path), "readback_receipt": str(sidecar.path),
                "readback_receipt_sha256": sidecar.sha, "legacy_issuer_receipt": contents != encodings[0]}


prepare_s23_stock_recovery = prepare_amlogic_stock_recovery
verify_s23_stock_recovery = verify_amlogic_stock_recovery
