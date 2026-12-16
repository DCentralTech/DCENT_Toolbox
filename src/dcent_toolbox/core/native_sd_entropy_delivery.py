# SPDX-License-Identifier: GPL-3.0-only
"""PRIVATE Linux ordinary-file rehearsal; no CLI, device or generation route.

Authenticate the pristine signed original before opening private preparation
inputs. A separate durable delivery claim is consumed before personalized bytes
are copied. The original preparation claim stays claimed. No claim protects
against copied secrets, deleted tool state or malicious root.
"""
from __future__ import annotations

from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid

from . import native_sd_entropy_data as prep
from . import sdcard_writer

PROFILE = "dcentos.private-native-sd-entropy-delivery/v1"
PURPOSE = "ordinary-file-rehearsal-only"
CLAIM = "delivery-claim.json"
CHUNK = 1024 * 1024


class DeliveryError(ValueError):
    """Sanitized public failure; detailed error stays in the private output."""


def _json(raw):
    value = json.loads(raw, object_pairs_hook=prep.entropy_unique)
    if not isinstance(value, dict):
        raise ValueError("object document required")
    return value


def _inventory():
    result = prep.loaded_sources()
    for owner in (sys.modules[__name__], prep, prep.entropy, sdcard_writer, *prep.owners()):
        path = Path(owner.__file__).resolve()
        if not path.is_relative_to(prep.PACKAGE_ROOT):
            raise ValueError("private package source generation required")
        body = path.read_bytes()
        result[str(path)] = {"bytes": len(body), "sha256": prep.digest(body)}
    return result


def _historical(value):
    # Historical source pins describe preparation, not this later delivery
    # generation. Never relabel them as current, execute them or reopen paths.
    if not isinstance(value, dict) or not value or len(value) > 8192:
        raise ValueError("historical preparation inventory required")
    for name, pin in value.items():
        if (not isinstance(name, str) or not name.startswith("/") or len(name) > 4096
                or not isinstance(pin, dict) or set(pin) != {"bytes", "sha256"}
                or type(pin["bytes"]) is not int or not 0 < pin["bytes"] <= 128 * CHUNK
                or not isinstance(pin["sha256"], str)
                or re.fullmatch("[0-9a-f]{64}", pin["sha256"]) is None):
            raise ValueError("invalid historical source pin")
    return value


def _selection(selected, source, target, version, channel):
    if not isinstance(selected, dict):
        raise ValueError("authenticated generic native source required")
    wanted = {"source_sha256": source.pin["sha256"], "board_target": target,
              "version": version, "channel": channel, "data_bytes": prep.DATA_BYTES,
              "data_label": "DCENT_SD_DATA", "consumer": prep.CONSUMER}
    if any(type(selected.get(k)) is not type(v) or selected[k] != v for k, v in wanted.items()):
        raise ValueError("authenticated source selection differs")
    sector, identity = selected.get("data_start_sector"), selected.get("data_uuid")
    if (type(sector) is not int or sector <= 0 or not isinstance(identity, str)
            or str(uuid.UUID(identity)) != identity or uuid.UUID(identity).int == 0):
        raise ValueError("canonical data geometry and UUID required")
    start, end = sector * 512, sector * 512 + prep.DATA_BYTES
    if end > source.info.st_size:
        raise ValueError("data span leaves authenticated source")
    return start, end


def _write_all(fd, body, offset):
    view = memoryview(body)
    while view:
        count = os.pwrite(fd, view, offset)
        if count <= 0 or count > len(view):
            raise OSError("incomplete private span write")
        view = view[count:]
        offset += count


def _read_exact(fd, offset, count):
    chunks = []
    while count:
        chunk = os.pread(fd, min(CHUNK, count), offset)
        if not chunk:
            raise OSError("incomplete private readback")
        chunks.append(chunk)
        offset += len(chunk)
        count -= len(chunk)
    return b"".join(chunks)


def _full_readback(destination, source, data, start, end, selected, seed, birth):
    """Compare every complement and data byte, then independently decode data."""
    copied_hash = hashlib.sha256()
    for begin, finish, expected in ((0, start, source), (end, source.info.st_size, source)):
        offset = begin
        while offset < finish:
            amount = min(CHUNK, finish - offset)
            actual = _read_exact(destination, offset, amount)
            if actual != _read_exact(expected.fd, offset, amount):
                raise ValueError("full nondata complement differs")
            offset += amount
    observed_data = _read_exact(destination, start, end - start)
    if observed_data != data.raw:
        raise ValueError("full detached data span differs")
    checked = prep.strict_data(observed_data, selected, seed.raw, birth.raw)
    offset = 0
    while offset < source.info.st_size:
        chunk = _read_exact(destination, offset, min(CHUNK, source.info.st_size - offset))
        copied_hash.update(chunk)
        offset += len(chunk)
    if os.pread(destination, 1, source.info.st_size):
        raise ValueError("private carrier has unexpected tail")
    return {"full_complement_equal": True, "full_detached_data_equal": True,
            "complete_image_bytes_verified": source.info.st_size,
            "data_span": [start, end], "strict_data": checked,
            "private_personalized_sha256": copied_hash.hexdigest()}


def _check_carrier(fd, output, info):
    named = os.stat("personalized.img", dir_fd=output, follow_symlinks=False)
    if (prep.stable(info) != prep.stable(os.fstat(fd)) or prep.stable(info) != prep.stable(named)
            or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("private carrier inode or metadata changed")


def rehearse(image, target, version, channel, public, prepared, package, declaration, output,
             *, plan=False, fault=None, authenticate_source=prep.authenticate):
    """Only fresh ordinary files; internal fault/auth seams serve TEST fixtures.

    Plan may retain a private snapshot of public signed inputs and a nonsecret
    plan, but never claims delivery, copies private payloads or creates a carrier.
    Exceptions expose no private path, declaration, pair or personalized digest.
    """
    if sys.platform != "linux":
        raise DeliveryError("Optional file rehearsal requires Linux.")
    checkpoint = fault or (lambda _name: None)
    out = -1
    claimed = False
    with ExitStack() as stack:
        try:
            declaration = prep.entropy._validated_declaration(declaration)
            if declaration["board_target"] != target:
                raise ValueError("operator target differs")
            image, public, prepared, package, output = map(
                Path, (image, public, prepared, package, output))
            if not version or channel not in ("beta", "stable") or type(plan) is not bool:
                raise ValueError("exact version, channel and boolean plan required")
            directories, inputs = [], []

            def directory(path, private=False):
                fd = prep.directory(path, private=private)
                stack.callback(os.close, fd)
                directories.append((path, fd, private))
                return fd

            def item(parent, name, limit, private=False):
                value = prep.Input(parent, name, limit, private=private)
                stack.callback(value.close)
                inputs.append(value)
                return value

            parent = directory(output.parent, True)
            out = prep.child_directory(parent, output.name)
            stack.callback(os.close, out)
            directories.append((output, out, True))
            os.fsync(parent)
            source_parent = directory(image.parent)
            source = item(source_parent, image.name, 512 * CHUNK)
            key_parent = directory(public.parent)
            authority = item(key_parent, public.name, 16384)
            supplied = {image.name: source, "release.pub": authority}
            if image.name == "release.pub":
                raise ValueError("reserved source basename")
            for suffix, limit in ((".manifest.json", CHUNK), (".sig", 64),
                                  (".runtime-image.json", 4096), (".runtime-image.sig", 64)):
                supplied[image.name + suffix] = item(source_parent, image.name + suffix, limit)
            snapshot = prep.child_directory(out, "authenticated-source")
            stack.callback(os.close, snapshot)
            for name, value in supplied.items():
                fd = prep.new_file(snapshot, name, value.raw)
                os.close(fd)
            os.fsync(snapshot)
            selected = authenticate_source(snapshot, image.name, target, version, channel)
            start, end = _selection(selected, source, target, version, channel)
            # The first private preparation/package open is AFTER authentication.
            checkpoint("authenticated")
            current_sources = _inventory()
            prepared_fd = directory(prepared, True)
            fcntl.flock(prepared_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if any(name.startswith("delivery-") for name in os.listdir(prepared_fd)):
                raise ValueError("delivery already claimed or ambiguous")
            receipt = item(prepared_fd, "private-receipt.json", 2 * CHUNK, True)
            receipt_body = _json(receipt.raw)
            historical_sources = _historical(receipt_body.get("loaded_sources"))
            fixed = {"profile": prep.PROFILE, "status": "private_data_prepared_and_verified",
                     "source": selected, "declaration": declaration,
                     "source_inputs": {name: value.pin for name, value in supplied.items()},
                     "public_key_sha256": authority.pin["sha256"],
                     "claim_consumed_before_copy": True, "source_inputs_unchanged": True,
                     "physical_identity_verified": False, "installation_performed": False,
                     "output_kind": "detached-private-data-only"}
            if any(type(receipt_body.get(k)) is not type(v) or receipt_body[k] != v
                   for k, v in fixed.items()):
                raise ValueError("prepared receipt/source transaction differs")
            package_fd = directory(package, True)
            fcntl.flock(package_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = item(package_fd, "state.json", 4096, True)
            if (_json(state.raw) != {"profile": prep.entropy.PROFILE, "state": "claimed"}
                    or ".state.new" in os.listdir(package_fd)):
                raise ValueError("original package is not durably claimed")
            manifest = _json(item(package_fd, "private-manifest.json", 8192, True).raw)
            if (manifest.get("profile") != prep.entropy.PROFILE
                    or manifest.get("declaration") != declaration
                    or type(manifest.get("seed_bytes")) is not int or manifest["seed_bytes"] != 512
                    or manifest.get("requested_helper_mode") != "--initialize-if-missing-at"):
                raise ValueError("original prepared package identity differs")
            keys = directory(package / "keys", True)
            seed = item(keys, "random-seed", 512, True)
            birth = item(keys, ".random-seed.born", 104, True)
            pair = prep.entropy._pair(keys)
            if pair != manifest.get("pair") or pair != receipt_body.get("private_pair"):
                raise ValueError("original claimed pair differs")
            data = item(prepared_fd, "data.ext4", prep.DATA_BYTES, True)
            if data.info.st_size != prep.DATA_BYTES:
                raise ValueError("exact detached data extent required")
            strict = prep.strict_data(data.raw, selected, seed.raw, birth.raw)
            if strict != receipt_body.get("readback"):
                raise ValueError("prepared strict readback differs")

            def recheck():
                for path, fd, private in directories:
                    prep.same_directory(path, fd, private=private)
                for value in inputs:
                    value.check()
                if prep.entropy._pair(keys) != pair:
                    raise ValueError("private pair changed")
                observed = _inventory()
                if any(observed.get(name) != pin for name, pin in current_sources.items()):
                    raise ValueError("delivery source generation changed")
                delivery_names = {name for name in os.listdir(prepared_fd) if name.startswith("delivery-")}
                if delivery_names != ({CLAIM} if claimed else set()):
                    raise ValueError("delivery state changed")

            checkpoint("before_claim")
            recheck()
            summary = {"status": "file_delivery_plan_validated" if plan else "private_file_delivery_verified",
                       "board_target": target, "source_image_sha256": source.pin["sha256"],
                       "image_bytes": source.info.st_size, "data_bytes": prep.DATA_BYTES,
                       "physical_device_contact": False, "installation_performed": False,
                       "purpose": PURPOSE, "delivery_claim_performed": not plan}
            if plan:
                prep.json_at(out, "plan.json", summary)
                recheck()
                return summary
            checkpoint("claim_start")
            claim_body = {"profile": PROFILE, "state": "claimed", "purpose": PURPOSE,
                          "declaration": declaration, "source": selected,
                          "preparation_receipt": receipt.pin, "private_data": data.pin,
                          "private_pair": pair, "output_inode": [os.fstat(out).st_dev, os.fstat(out).st_ino]}
            # Exclusive direct creation makes even a partially written claim
            # unavailable for automatic reuse. Explicit fsync precedes copying.
            prep.json_at(prepared_fd, CLAIM, claim_body)
            claimed = True
            item(prepared_fd, CLAIM, CHUNK, True)
            checkpoint("claimed")
            recheck()
            carrier = prep.new_file(out, "personalized.img")
            stack.callback(os.close, carrier)
            checkpoint("before_copy")
            recheck()
            with os.fdopen(os.dup(source.fd), "rb", buffering=0) as reader:
                with os.fdopen(os.dup(carrier), "r+b", buffering=0) as writer:
                    count, copied_hash = sdcard_writer._stream_copy_blocking(
                        reader, writer, CHUNK, source.info.st_size, None)
                    # The existing primitive intentionally suppresses fsync
                    # errors. This transaction requires another strict fsync.
                    writer.flush()
                    os.fsync(carrier)
            if count != source.info.st_size or copied_hash != source.pin["sha256"]:
                raise ValueError("source copy differs from authenticated original")
            checkpoint("copied_original")
            recheck()
            _write_all(carrier, data.raw, start)
            os.fsync(carrier)
            os.fsync(out)
            checkpoint("personalized")
            info = os.fstat(carrier)
            if info.st_size != source.info.st_size:
                raise ValueError("private carrier length differs")
            _check_carrier(carrier, out, info)
            checked = _full_readback(carrier, source, data, start, end, selected, seed, birth)
            checkpoint("verified")
            recheck()
            _check_carrier(carrier, out, info)
            os.fsync(carrier)
            private_receipt = {"profile": PROFILE, **summary, "source": selected,
                               "declaration": declaration, "preparation_receipt": receipt.pin,
                               "preparation_source_inventory_historical": historical_sources,
                               "delivery_loaded_sources_after_authentication": current_sources,
                               "delivery_loaded_sources_final": _inventory(),
                               "preparation_and_delivery_inventories_identical": historical_sources == current_sources,
                               "private_pair": pair, "private_data": data.pin,
                               "verification": checked, "data_uuid": selected["data_uuid"],
                               "data_label": selected["data_label"], "delivery_claim": claim_body,
                               "no_release_signature_created": True, "source_inputs_unchanged": True}
            prep.json_at(out, ".delivery-receipt.new", private_receipt)
            checkpoint("receipt_staged")
            recheck()
            _check_carrier(carrier, out, info)
            os.rename(".delivery-receipt.new", "private-delivery-receipt.json",
                      src_dir_fd=out, dst_dir_fd=out)
            os.fsync(out)
            return summary
        except Exception as error:
            if out >= 0:
                try:
                    prep.json_at(out, "delivery-failed.json", {
                        "profile": PROFILE, "status": "incomplete", "private_error": str(error),
                        "error_type": type(error).__name__, "delivery_claim_completed": claimed,
                        "partial_output_retained": True, "automatic_reuse_allowed": False})
                except Exception:
                    # A recording failure cannot transform a refused transaction
                    # into success or clear the separately durable claim.
                    pass
            raise DeliveryError("Optional file rehearsal incomplete; inspect private output.") from None
