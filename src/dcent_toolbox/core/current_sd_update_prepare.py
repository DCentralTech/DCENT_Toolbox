# SPDX-License-Identifier: GPL-3.0-only
"""Create a new authenticated-firmware SD image with retained offline user data.

The selected release and old snapshot are read-only. A proved image-owned
native startup preserves every data byte. The existing archive route needs
Linux e2fsprogs only when its new private data copy contains a stored daemon.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import threading

from . import current_sd_copy as custody
from . import current_sd_install
from . import current_sd_update as media
from . import current_sd_update_retirement as retirement
from .native_sd_image import _unique
from .native_sd_image import _regular, _open_regular
from .sparse_output import write_sparse_chunks


class _UsedSnapshot(custody._File):
    """Hold one regular snapshot FD; read/hash only MBR and selected user data.

    The inherited inode/metadata custody applies to the whole named file. The
    reported digest explicitly covers selected ranges, never the whole card.
    Capacity padding and previous firmware are not copied or made authoritative.
    """
    def __init__(self, directory, name, source_mbr, source_offset, *, target):
        self.source_mbr, self.source_offset, self.target = source_mbr, source_offset, target
        self.data_offset = None
        super().__init__(directory, name, 4 * 1024**4)

    def region_chunks(self, start, count):
        if start < 0 or count < 0 or start + count > self.size:
            raise ValueError("complete selected native data extent required in offline snapshot")
        for at in range(start, start + count, custody.CHUNK):
            size = min(custody.CHUNK, start + count - at)
            body = os.pread(self.fd, size, at)
            if len(body) != size:
                raise ValueError("short selected offline snapshot extent")
            yield body

    def chunks(self):
        mbr = self.read_region(0, 512)
        offset = media.used_snapshot_data_offset(mbr, self.source_mbr, self.source_offset, target=self.target)
        if self.data_offset is not None and self.data_offset != offset:
            raise ValueError("Offline snapshot data location changed during preparation")
        self.data_offset = offset
        yield mbr
        yield from self.region_chunks(offset, media.DATA_BYTES)

    def read_region(self, start, count):
        return b"".join(self.region_chunks(start, count))

    def row(self):
        import hashlib
        regions = []
        for start, count in ((0, 512), (self.data_offset, media.DATA_BYTES)):
            digest = hashlib.sha256()
            for body in self.region_chunks(start, count):
                digest.update(body)
            regions.append({"offset": start, "bytes": count, "sha256": digest.hexdigest()})
        return {"path": str(self.path), "snapshot_capacity_bytes": self.size,
                "selected_regions": regions, "selection_sha256": self.sha,
                "selection_hash_order": "MBR then selected data extent",
                "whole_snapshot_content_hashed": False,
                "named_metadata": self.named_metadata, "held_metadata": self.held_metadata}


def _observe(path, target, current_image, version, channel, resources):
    image = custody._canonical(path)
    source_files, source, companions, report = custody._capture_pristine_release(
        image, target, version, channel, resources,
        non_pristine_error="Signed current media update requires the original signed native release image; prepared retained-data images can be installed directly")
    document = json.loads(companions[".manifest.json"], object_pairs_hook=_unique)
    offset = media.data_bounds(source, document)
    media.data_reader(source[offset:offset + media.DATA_BYTES], report["data_uuid"], target=target)
    prior_path = custody._canonical(current_image)
    prior_directory = custody._Directory(prior_path.parent)
    resources.append(prior_directory)
    prior = _UsedSnapshot(prior_directory, prior_path.name, source[:512], offset, target=target)
    resources.append(prior)
    data = prior.read_region(prior.data_offset, media.DATA_BYTES)
    filesystem, data_report, names = media.data_reader(data, report["data_uuid"], target=target)
    data_selection = media.retained_daemon_selection(filesystem, names)
    preserve = report.get("daemon_selection") is not None and data_selection is not None
    if (target in media.bm1396_sd_media.TARGETS or target in media.stock_data.TARGETS) and not preserve:
        raise ValueError("Byte-exact data update requires an audited authenticated bundled-daemon root "
                         "and inert retained compatibility settings; original files are unchanged")
    override = names.get(b"dcentrald")
    if not preserve and override is not None and override["kind"] not in (0x8000, 0xA000):
        raise ValueError("Managed /data/dcentrald is a directory; preserve it and resolve the daemon override before update")
    selected = dict(report, update_profile=media.PRESERVED_PROFILE if preserve else media.PROFILE,
                    operation="update",
                    source_files=[item.row() for item in source_files],
                    data_offset=offset, current_image={"image_path": str(prior_path),
                    "image_bytes": prior.size,
                    "file": prior.row(), "retained_data": data_report},
                    managed_prior_override=override,
                    data_selection=data_selection if preserve else None,
                    data_preserved_byte_exact=preserve or override is None,
                    current_image_preserved=True,
                    update_scope=("new signed firmware; preserve every operator-data byte; authenticated image uses bundled daemon"
                                  if preserve else "new signed firmware; retain configuration and identity; archive managed prior daemon override"))
    custody._check_release_inputs(source_files, [prior], selected)
    return selected, source_files, prior, source, companions, data


def inspect_for_update(path, target, *, current_image, version, channel="beta"):
    """Plan current-media updates; return None only for historical schemas."""
    image, _ = current_sd_install.select_current_sd_input(
        path, target, version=version, channel=channel, allow_published=True,
        discover_version=version is None)
    if image is None:
        return None
    if current_image is None:
        raise ValueError("A complete offline current-card snapshot is required for update")
    custody._require_backend()
    with custody._resources() as resources:
        return _observe(image, target, current_image, version, channel, resources)[0]


def _retirement_tool_path(tool):
    selected = shutil.which(tool)
    if not selected:
        raise ValueError("Install e2fsprogs (debugfs and e2fsck) on the Linux preparation host to archive the managed daemon override")
    return Path(selected).resolve()


def _run_tool(tool, data, command, directory, *, cwd="/"):
    """Fixed e2fsprogs operation on one new ordinary file; bounded direct child."""
    selected = _retirement_tool_path(tool)
    with custody._resources() as resources:
        tool_dir = custody._Directory(selected.parent)
        resources.append(tool_dir)
        executable = custody._File(tool_dir, selected.name, 128 * 1024**2)
        resources.append(executable)
        if not os.fstat(executable.fd).st_mode & 0o111:
            raise ValueError("Executable e2fsprogs host tool required")
        fd = os.open(data, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        process, pending, old_handlers = None, [], {}
        # Signals must not throw between child creation and Process ownership.
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGTERM, signal.SIGINT):
                old_handlers[signum] = signal.getsignal(signum)
                signal.signal(signum, lambda number, frame: pending.append(number))
        log = directory / (tool + ".log")
        try:
            with log.open("xb") as output:
                argv = ["/proc/self/fd/" + str(executable.fd), *command,
                        "/proc/self/fd/" + str(fd)]
                process = subprocess.Popen(argv, cwd=cwd, env={"LC_ALL": "C", "LANG": "C"},
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                    pass_fds=(executable.fd, fd))
                if pending:
                    raise InterruptedError("SD preparation interrupted after acquiring formatter child")
                try:
                    code = process.wait(timeout=30)
                except subprocess.TimeoutExpired as error:
                    raise ValueError("e2fsprogs operation exceeded 30 seconds; original inputs unchanged") from error
                if pending:
                    raise InterruptedError("SD preparation interrupted while retiring formatter child")
            with log.open("rb") as stream:
                body = stream.read(65537)
            if len(body) > 65536 or code != 0:
                raise ValueError("e2fsprogs operation failed; original inputs unchanged: " + body[:4096].decode(errors="replace"))
            executable.check()
            return {"tool": executable.row(), "arguments": command,
                    "returncode": code, "log": media.pin(body), "direct_child_reaped": True}
        finally:
            try:
                if process is not None:
                    # These fixed debugfs/e2fsck operations spawn no children.
                    # Retire this direct Process; no general tree claim is made.
                    if process.poll() is None:
                        try:
                            process.kill()
                        except ProcessLookupError:
                            pass
                    process.wait(timeout=5)
            finally:
                os.close(fd)
                for signum, handler in old_handlers.items():
                    signal.signal(signum, handler)
                if pending:
                    raise InterruptedError("SD preparation interrupted; formatter direct child retired")


def _override_record(filesystem, override, original, backup):
    return {"inode": override, "inode_bytes_hex": filesystem.inode(override["inode"]).hex(),
            "content": media.pin(original), "gzip": media.pin(backup)}


def _retire_override(data, identity):
    filesystem, before, names = media.data_reader(data, identity)
    override = names.get(b"dcentrald")
    if override is None:
        return data, None, None, []
    _row, original = filesystem.content(override["inode"])
    backup = media.compress(original)
    metadata = _override_record(filesystem, override, original, backup)
    with tempfile.TemporaryDirectory(prefix="dcent-sd-override-") as temporary:
        directory = Path(temporary)
        image = directory / "new-data.ext4"
        with image.open("xb") as stream:
            image.chmod(0o600)
            write_sparse_chunks(stream, (data,))
            stream.flush()
            os.fsync(stream.fileno())
        commands = [_run_tool(tool, image, command, directory)
                    for tool, command in zip(("debugfs", "e2fsck"), retirement.COMMANDS)]
        with _open_regular(image, _regular(image, media.DATA_BYTES)) as stream:
            changed = stream.read(media.DATA_BYTES + 1)
    _verify_retired_data(filesystem, before, names, changed, identity)
    return changed, backup, metadata, commands


def _verify_retired_data(filesystem, before, names, changed, identity):
    override = names[b"dcentrald"]
    after_fs, after, remaining = media.data_reader(changed, identity, require_bundled=True)
    if set(remaining) != set(names) - {b"dcentrald"}:
        raise ValueError("managed override removal changed another data path")
    for name, row in remaining.items():
        old = dict(names[name])
        if name == b"":
            old["sha256"] = row["sha256"]  # The root directory loses exactly one checked name.
        if row["inode"] == override["inode"]:
            old["nlink"] -= 1
        if row != old:
            raise ValueError("managed override removal changed retained file bytes/ownership/mode: " + name.hex())
        if name and row["inode"] != override["inode"] and (
                filesystem.inode(row["inode"]) != after_fs.inode(row["inode"])):
            raise ValueError("managed override removal changed another retained inode")
    if before["uuid"] != after["uuid"]:
        raise ValueError("managed override removal changed data UUID")


def validate_update_resume(inspection, *, expected_image_sha256, expected_snapshot_selection_sha256):
    """Check the signed replacement and exact retained snapshot selection pins."""
    image_pin = custody.validate_resume_pin(True, expected_image_sha256)
    if not isinstance(expected_snapshot_selection_sha256, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", expected_snapshot_selection_sha256):
        raise ValueError("An independently recorded snapshot selection SHA-256 is required for update resume")
    snapshot_pin = expected_snapshot_selection_sha256.lower()
    custody._need(inspection["update_profile"] in (media.PRESERVED_PROFILE, media.PROFILE),
                  "Update resume requires an authenticated retained-DATA profile")
    custody._need(inspection["image_sha256"] == image_pin,
                  "Authenticated image SHA-256 differs from the supplied pin")
    custody._need(inspection["current_image"]["file"]["selection_sha256"] == snapshot_pin,
                  "Prior snapshot selection SHA-256 differs from the supplied pin")


def _existing_update_prefix(directory, name, body, pin):
    return custody._verified_existing_prefix(
        directory, name, pin["bytes"], pin["sha256"],
        lambda start, stop: custody._bytes_chunks(body, start, stop),
    )


def _complete_update_file(directory, name, body, prefix):
    custody._complete_copy_file(directory, name, len(body),
                               lambda start=0: custody._bytes_chunks(body, start), prefix)


def _hold_binding(directory, name, body, prefix, resources, *, complete):
    if complete:
        _complete_update_file(directory, name, body, prefix)
    item = custody._File(directory, name, len(body))
    resources.append(item)
    custody._need(item.sha == media.pin(body)["sha256"], "Update binding differs")
    custody._sync_resumed_files([item], {name: prefix} if prefix is not None else {})
    os.fsync(directory.fd)
    os.fsync(directory.parent.fd)
    return item


def _held_bytes(directory, name, limit, resources):
    item = custody._File(directory, name, limit)
    resources.append(item)
    return b"".join(item.chunks())


def _completed_retirement(directory, name, byte_count, offset, resources):
    """Recover exact staged role bytes from a complete previous publication."""
    image = custody._File(directory, name, byte_count)
    resources.append(image)
    custody._need(image.size == byte_count, "Complete previously prepared retirement image required")
    replacement = b"".join(image.chunks(offset, offset + media.DATA_BYTES))
    backup = _held_bytes(directory, name + media.BACKUP_SUFFIX, media.MAX_GZIP, resources)
    pristine = _held_bytes(directory, name + media.TEMPLATE_SUFFIX, media.MAX_GZIP, resources)
    body = _held_bytes(directory, name + ".update.json", 16 * 1024**2, resources)
    receipt = json.loads(body, object_pairs_hook=_unique)
    custody._need(isinstance(receipt, dict) and media.encoded(receipt) == body and "tool_runs" in receipt,
                  "Complete previously prepared retirement receipt required")
    return replacement, backup, pristine, receipt["tool_runs"]


def _validate_retirement(staged, data, original_release_data, identity):
    changed, backup, pristine, tool_runs = staged
    retirement.validate_tool_runs(tool_runs)
    filesystem, before, names = media.data_reader(data, identity)
    override = names[b"dcentrald"]
    _row, original = filesystem.content(override["inode"])
    custody._need(media.decode_gzip(backup, len(original)) == original,
                  "Retirement backup differs from the supplied snapshot override")
    custody._need(media.decode_gzip(pristine, media.DATA_BYTES) == original_release_data,
                  "Retirement template differs from the authenticated release DATA")
    _verify_retired_data(filesystem, before, names, changed, identity)
    return changed, backup, _override_record(filesystem, override, original, backup), tool_runs, pristine


def _retirement_inputs(directory, stage_name, binding_name, binding, prefix, *, existing, final_names,
                       image, source_bytes, offset, data, original_release_data, identity, resources, outcome):
    published = existing - {binding_name, stage_name}
    seen = None
    if stage_name in existing:
        held, staged, seen = retirement.read_stage(directory, stage_name, binding, resources)
        if staged is not None:
            return staged, held, None
        custody._need(not published and prefix is not None and prefix.st_size == len(binding),
                      "Interrupted retirement stage requires its complete binding and no release output")
    if published:
        custody._need(published == final_names,
                      "Incomplete retirement output requires its sealed retirement stage")
        return _completed_retirement(directory, image, source_bytes, offset, resources), None, None

    for tool in ("debugfs", "e2fsck"):
        _retirement_tool_path(tool)
    bound = _hold_binding(directory, binding_name, binding, prefix, resources, complete=True)
    if seen is not None:
        retirement.discard_incomplete(directory, stage_name, seen)
    changed, backup, _record, tool_runs = _retire_override(data, identity)
    pristine = media.compress(original_release_data)
    bound.check()
    custody._write(directory, stage_name, retirement.stage_chunks(binding, changed, backup, pristine, tool_runs))
    held, staged, _seen = retirement.read_stage(directory, stage_name, binding, resources)
    custody._need(staged is not None, "Verified retirement staging did not complete")
    os.fsync(held.fd)
    os.fsync(directory.fd)
    os.fsync(directory.parent.fd)
    outcome["retirement_stage_created"] = True
    return staged, held, bound


def prepare_current_sd_update(path, target, *, current_image, output, version, channel="beta", expected,
                              resume=False, expected_image_sha256=None, expected_snapshot_selection_sha256=None):
    """Publish or resume a regular-file bundle while keeping both source files read-only."""
    custody._require_backend()
    outcome = {"accepted": False, "output_created": False, "original_card_written": False,
               "release_input_written": False}
    output = custody._canonical(output)
    try:
        with custody._resources() as resources:
            release_image, _ = current_sd_install.select_current_sd_input(
                path, target, version=version, channel=channel, allow_published=True,
                discover_version=version is None)
            if release_image is None:
                raise ValueError("The reviewed signed SD release is no longer available")
            selected, files, prior, source, companions, data = _observe(
                release_image, target, current_image, version, channel, resources)
            if selected != expected:
                raise ValueError("Release or used-card snapshot changed since review")
            if resume:
                validate_update_resume(selected, expected_image_sha256=expected_image_sha256,
                                       expected_snapshot_selection_sha256=expected_snapshot_selection_sha256)
            elif expected_image_sha256 is not None or expected_snapshot_selection_sha256 is not None:
                raise ValueError("Expected update digests are used only with --resume")
            version = selected["version"]
            image = Path(selected["image_path"]).with_name(custody.source_image_name(selected))
            if any(output == parent or parent in output.parents for parent in (image.parent, prior.path.parent)):
                raise ValueError("Prepared update must be outside both original input folders")
            parent = custody._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Choose an owned output parent without group or world write permission")
            preserve = selected["update_profile"] == media.PRESERVED_PROFILE
            retires = not preserve and selected["managed_prior_override"] is not None
            offset = selected["data_offset"]
            original_release_data = source[offset:offset + media.DATA_BYTES]
            source_manifest = companions.pop(".manifest.json")
            receipt = image.name + ".update.json"
            binding_name = image.name + ".update-in-progress.json"
            stage_name = image.name + ".retirement-stage"
            source_archive = selected.get("source_archive")
            scope = {
                "board_target": target, "image": image.name, "version": version, "channel": channel,
                "release_image_sha256": selected["image_sha256"],
                "snapshot_selection_sha256": selected["current_image"]["file"]["selection_sha256"],
                "source_format": selected.get("source_format"),
                "source_archive_sha256": source_archive["sha256"] if source_archive else None,
            }
            suffixes = {"", ".manifest.json", media.SOURCE_SUFFIX, media.TEMPLATE_SUFFIX, *companions}
            if retires:
                suffixes.add(media.BACKUP_SUFFIX)
            final_names = {image.name + suffix for suffix in suffixes} | {receipt}

            custody._check_release_inputs(files, [prior], selected)
            parent.check()
            if not resume:
                if retires:
                    for tool in ("debugfs", "e2fsck"):
                        _retirement_tool_path(tool)
                os.mkdir(output.name, 0o700, dir_fd=parent.fd)
                outcome["output_created"] = True
            directory = custody._Directory(output, parent=parent)
            resources.append(directory)
            custody._lock_copy_directory(directory)
            existing = set(os.listdir(directory.fd))
            prefixes = {}
            in_progress = stage_file = None
            if resume:
                outcome["existing_output_reused"] = True
                transient_names = {binding_name, stage_name} if retires else {binding_name}
                custody._need(existing <= final_names | transient_names,
                              "Unexpected existing retained-DATA update filenames")
            else:
                custody._need(not existing, "New retained-DATA update directory must be empty")

            if retires:
                binding = media.encoded({"schema": "dcentos.current-sd-update-retirement-in-progress/v1", **scope})
                if binding_name in existing:
                    prefixes[binding_name] = _existing_update_prefix(directory, binding_name, binding, media.pin(binding))
                staged, stage_file, in_progress = _retirement_inputs(
                    directory, stage_name, binding_name, binding, prefixes.get(binding_name), existing=existing,
                    final_names=final_names, image=image.name, source_bytes=len(source), offset=offset, data=data,
                    original_release_data=original_release_data, identity=selected["data_uuid"],
                    resources=resources, outcome=outcome)
                replacement, backup, override, tool_runs, pristine = _validate_retirement(
                    staged, data, original_release_data, selected["data_uuid"])
                if stage_file is not None and in_progress is None:
                    outcome["retirement_stage_reused"] = True
            else:
                replacement, backup, override, tool_runs = data, None, None, []
                pristine = media.compress(original_release_data)
            derived = source[:offset] + replacement + source[offset + media.DATA_BYTES:]
            derived_pin = media.pin(derived)
            document = {"schema": media.PRESERVED_SCHEMA if preserve else media.SCHEMA,
                        "board_target": target, "image": image.name,
                        "image_size_bytes": derived_pin["bytes"], "image_sha256": derived_pin["sha256"],
                        "version": version, "channel": channel,
                        "operator_data_publisher_authenticated": False, "selected_daemon": "bundled",
                        "source": {"image": media.pin(source), "manifest": media.pin(source_manifest),
                                   "pristine_data_gzip": media.pin(pristine)},
                        "data": {"offset": offset, **media.pin(replacement), "uuid": selected["data_uuid"]}}
            if preserve:
                document.update(data_policy=media.DATA_POLICY, daemon_selection=selected["daemon_selection"],
                                data_selection=selected["data_selection"])
            else:
                document["prior_override"] = override
            bodies = {"": derived, ".manifest.json": media.encoded(document),
                      media.SOURCE_SUFFIX: source_manifest, media.TEMPLATE_SUFFIX: pristine,
                      **companions}
            if backup is not None:
                bodies[media.BACKUP_SUFFIX] = backup
            bodies = {image.name + suffix: body for suffix, body in bodies.items()}
            pins = {name: (derived_pin if name == image.name else media.pin(body)) for name, body in bodies.items()}
            if not retires:
                binding = media.encoded({"schema": "dcentos.current-sd-update-in-progress/v1", **scope,
                                         "output_image_sha256": document["image_sha256"]})
                if binding_name in existing:
                    prefixes[binding_name] = _existing_update_prefix(directory, binding_name, binding, media.pin(binding))
            custody._check_release_inputs(files, [prior], selected)
            if resume:
                if binding_name in prefixes:
                    custody._need(receipt not in existing or prefixes[binding_name].st_size == len(binding),
                                  "Update receipt precedes complete update binding")
                for name in sorted(existing & pins.keys()):
                    prefixes[name] = _existing_update_prefix(directory, name, bodies[name], pins[name])
                if receipt in existing:
                    custody._need(all(name in prefixes and prefixes[name].st_size == pin["bytes"]
                                     for name, pin in pins.items()),
                                  "Update receipt precedes complete authenticated update files")
                elif not retires and existing and binding_name not in existing:
                    outcome["legacy_partial_adopted"] = True
            if in_progress is None and (receipt not in existing or binding_name in existing):
                in_progress = _hold_binding(directory, binding_name, binding, prefixes.get(binding_name), resources,
                                            complete=receipt not in existing)
            if stage_file is not None:
                stage_file.check()
                os.fsync(stage_file.fd)
                os.fsync(directory.fd)
                os.fsync(parent.fd)
            if receipt not in existing:
                for name, body in bodies.items():
                    _complete_update_file(directory, name, body, prefixes.get(name))
            from .current_sd_install import inspect_current_sd_install
            checked = inspect_current_sd_install(output / image.name, target, version=version, channel=channel)
            if not checked or checked["image_sha256"] != document["image_sha256"]:
                raise ValueError("independent derived-update readback differs")
            custody._check_release_inputs(files, [prior], selected)
            result = {"state": "signed_current_sd_update_prepared", "output_directory": str(output),
                      "output_image": str(output / image.name), "output_image_sha256": document["image_sha256"],
                      "data_preserved_byte_exact": replacement == data,
                      "configuration_and_identity_retained": True,
                      "managed_prior_override_archived": override is not None,
                      "old_card_preserved_as_fallback": True, "selected_daemon": "bundled",
                      "operator_data_publisher_authenticated": False,
                      "tool_runs": tool_runs, "inspection": checked}
            if "source_format" in selected:
                result["source_format"] = selected["source_format"]
            if "source_archive" in selected:
                result["source_archive"] = selected["source_archive"]
            if preserve:
                result.update(data_policy=media.DATA_POLICY, daemon_selection=selected["daemon_selection"],
                              data_selection=selected["data_selection"])
            receipt_body = media.encoded(result)
            pins[receipt] = media.pin(receipt_body)
            if receipt in existing:
                prefixes[receipt] = _existing_update_prefix(directory, receipt, receipt_body, pins[receipt])
            if resume:
                outcome["retained_prefix_bytes"] = {name: prefix.st_size for name, prefix in prefixes.items()}
            _complete_update_file(directory, receipt, receipt_body, prefixes.get(receipt))
            directory.check()
            names = pins.keys() | {item.name for item in (in_progress, stage_file) if item is not None}
            if set(os.listdir(directory.fd)) != names:
                raise ValueError("prepared update namespace changed")
            output_files = []
            for name, pin in pins.items():
                item = custody._File(directory, name, pin["bytes"])
                resources.append(item)
                output_files.append(item)
                if item.size != pin["bytes"] or item.sha != pin["sha256"]:
                    raise ValueError("prepared update bytes changed after publication")
            if resume:
                custody._sync_resumed_files(output_files, prefixes)
            custody._check_release_inputs(files, [prior], selected)
            for item in output_files:
                item._identity()
            os.fsync(directory.fd)
            os.fsync(parent.fd)
            transient_files = [item for item in (stage_file, in_progress) if item is not None]
            if transient_files:
                for item in transient_files:
                    item.check()
                    os.unlink(item.name, dir_fd=directory.fd)
                os.fsync(directory.fd)
                os.fsync(parent.fd)
            directory.check()
            custody._need(set(os.listdir(directory.fd)) == pins.keys(), "Final retained-DATA update namespace changed")
            if retires and stage_file is None:
                outcome["completed_retirement_output_verified"] = True
            outcome.update(accepted=True, all_release_files_and_receipt_synced=True,
                           directory_and_parent_fsync_completed=True, original_input_pins_rechecked=True)
            result["publication"] = outcome
            return result
    except BaseException as error:
        outcome.update(primary_error=repr(error), partial_output_preserved=(
            outcome["output_created"] or outcome.get("existing_output_reused", False)))
        raise custody.CopyError("Current SD update failed: " + str(error), outcome) from error
