# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Stage an exact published OTA pair or complete verified prefixes on the host."""
from __future__ import annotations

from dataclasses import dataclass
from functools import partial
import os
from hashlib import sha256
from pathlib import Path
import tarfile

from . import current_sd_copy as ordinary
from .artifact_contract import ArtifactInspectionError, NonInstallableArtifactError
from .firmware_validator import SHA256_HEX_RE
from .install_methods import canonical_install_policy_target
from .install_package import (
    MAX_INSTALL_ARCHIVE_SIZE,
    _load_from_tar,
    verify_detached_release_signature,
)
from .native_sd_zip import decode_signed_pair_zip
from .published_sysupgrade import published_sysupgrade_target, select_published_sysupgrade_pair

_MAX_TRANSFER_ZIP_SIZE = MAX_INSTALL_ARCHIVE_SIZE + (1024 * 1024)


@dataclass(frozen=True)
class _StagedMember:
    name: str
    data: bytes
    maximum: int
    sha: str

    @property
    def size(self):
        return len(self.data)


def _hold_member(directory, name, maximum, resources):
    held = ordinary._File(directory, name, maximum)
    resources.append(held)
    data = b"".join(held.chunks())
    digest = sha256(data).hexdigest()
    ordinary._need(digest == held.sha, f"Held {name} changed during capture")
    return held, _StagedMember(name, data, maximum, digest)


def _existing_prefix(directory, item):
    return ordinary._verified_existing_prefix(
        directory, item.name, item.size, item.sha, partial(ordinary._bytes_chunks, item.data))


def _append_prefix(directory, name, authenticated_bytes, before):
    ordinary._append_existing_prefix(
        directory, name, partial(ordinary._bytes_chunks, authenticated_bytes), before)


def stage_published_sysupgrade(source, output, *, board_target, resume=False, expected_archive_sha256=None,
                               repair_transfer=False, defer_self_update_policy=False):
    """Stage an authenticated tar and signature from loose files or a transfer ZIP.

    Fleet intake defers the self-update check to its typed update policy,
    which owns both the first-install restriction and the Stock95 exception.
    """
    outcome = {"output_created": False, "full_output_readback": False, "output_synced": False}
    try:
        ordinary._need(ordinary._backend_available(), "Published OTA staging requires the Linux anchored-file backend")
        ordinary._need(not repair_transfer or resume, "Use --repair-transfer with --resume")
        import fcntl

        if resume or expected_archive_sha256 is not None:
            ordinary._need(isinstance(expected_archive_sha256, str)
                           and SHA256_HEX_RE.fullmatch(expected_archive_sha256),
                           "An independently recorded archive SHA-256 is required for resume")
        source = Path(source).expanduser()
        from_zip = source.suffix.lower() == ".zip" and not source.is_dir()
        if not from_zip:
            source = select_published_sysupgrade_pair(source, board_target)
        source = ordinary._canonical(source)
        output = ordinary._canonical(Path(output).expanduser())
        if resume:
            ordinary._need(output.is_dir() and output != source.parent,
                           "Resume requires a separate existing published OTA staging directory")
        else:
            ordinary._need(not output.exists(), "Select a new published OTA staging directory")
        with ordinary._resources() as resources:
            origin = ordinary._Directory(source.parent)
            resources.append(origin)
            if from_zip:
                carrier = ordinary._File(origin, source.name, _MAX_TRANSFER_ZIP_SIZE)
                resources.append(carrier)
                name, archive_bytes, signature_bytes, zip_digest = decode_signed_pair_zip(
                    b"".join(carrier.chunks()), label="Published OTA ZIP", suffix=".tar",
                    max_payload_bytes=MAX_INSTALL_ARCHIVE_SIZE, max_zip_bytes=_MAX_TRANSFER_ZIP_SIZE,
                    expected_sha256=carrier.sha,
                )
                target = canonical_install_policy_target(board_target)
                ordinary._need(published_sysupgrade_target(name) == target,
                               f"Published sysupgrade filename does not match the requested board {target}.")
                archive = _StagedMember(name, archive_bytes, MAX_INSTALL_ARCHIVE_SIZE, sha256(archive_bytes).hexdigest())
                signature = _StagedMember(name + ".sig", signature_bytes, 64, sha256(signature_bytes).hexdigest())
                held_inputs = (carrier,)
            else:
                held_archive, archive = _hold_member(origin, source.name, MAX_INSTALL_ARCHIVE_SIZE, resources)
                held_signature, signature = _hold_member(origin, source.name + ".sig", 64, resources)
                held_inputs = (held_archive, held_signature)
            ordinary._need(signature.size == 64, "Published sysupgrade signature must be a raw Ed25519 signature")
            error = verify_detached_release_signature(
                manifest_bytes=archive.data, signature=signature.data, embedded_pubkey=None,
            )
            ordinary._need(error is None, f"Published sysupgrade archive failed detached verification: {error}")

            package = _load_from_tar(source.with_name(archive.name), published_bytes=archive.data)
            errors = package.validate()
            ordinary._need(not errors, "Published package validation failed: " + "; ".join(errors))
            ordinary._need(package.signature_status == "signed" and package.board_identity_signed,
                           "Published OTA staging requires a signed board and manifest")
            ordinary._need(package.manifest.installable is True
                           and (defer_self_update_policy or not package.self_update_denied),
                           "The signed package does not admit ordinary OTA intake")
            ordinary._need(package.source_archive_sha256 == archive.sha,
                           "Held published pair changed during authentication")
            if expected_archive_sha256 is not None:
                ordinary._need(archive.sha == expected_archive_sha256.lower(),
                               "Authenticated archive SHA-256 differs from the supplied pin")
            for item in held_inputs:
                item.check()

            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            ordinary._need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                           "Choose an owned output parent without group or world write permission")
            parent.check()
            if not resume:
                os.mkdir(output.name, 0o700, dir_fd=parent.fd)
                outcome["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            try:
                fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("Published OTA staging directory is already in use") from error
            files = {}
            copies = []
            members = (signature, archive)
            prefixes = {}
            companion_needs_repair = False
            if resume:
                outcome["existing_output_reused"] = True
                existing = set(os.listdir(directory.fd))
                ordinary._need(existing <= {item.name for item in members}, "Unexpected existing OTA staging filenames")
                prefixes = {item.name: _existing_prefix(directory, item)
                            for item in members if item.name in existing}
                companion = prefixes.get(signature.name)
                companion_needs_repair = archive.name in existing and (
                    companion is None or companion.st_size != signature.size)
                ordinary._need(not companion_needs_repair or repair_transfer,
                               "Existing archive requires its complete authenticated detached signature. "
                               "For a verified archive-first transfer, use --repair-transfer with --resume.")
            # Publish and verify the companion first so a visible archive
            # always goes through the existing detached-pair reader.
            for item in members:
                prefix = prefixes.get(item.name)
                if prefix is None:
                    ordinary._write(directory, item.name, (item.data,))
                elif prefix.st_size < item.size:
                    _append_prefix(directory, item.name, item.data, prefix)
                copy = ordinary._File(directory, item.name, item.maximum)
                resources.append(copy)
                copies.append(copy)
                ordinary._need((copy.size, copy.sha) == (item.size, item.sha),
                               f"Complete published OTA readback differs for {item.name}")
                if resume:
                    if prefix is not None:
                        ordinary._need(os.path.samestat(os.fstat(copy.fd), prefix),
                                       f"Existing {item.name} changed inode during resume")
                    os.fsync(copy.fd)
                files[item.name] = {"bytes": copy.size, "sha256": copy.sha}
            os.fsync(directory.fd)
            os.fsync(parent.fd)
            for item in (*held_inputs, *copies):
                item.check()
            ordinary._need(set(os.listdir(directory.fd)) == set(files), "Published OTA staging directory inventory changed")
            directory.check()
            outcome["full_output_readback"] = True
            outcome["output_synced"] = True
            if repair_transfer:
                outcome["detached_companion_repaired"] = companion_needs_repair
            if from_zip:
                outcome["source_zip"] = {
                    "path": str(source), "bytes": carrier.size, "sha256": zip_digest,
                    "archive_member": archive.name, "signature_member": signature.name,
                }
        return {
            "schema": "dcentos.toolbox.published-sysupgrade-staging/v1",
            "state": "published_sysupgrade_pair_resumed" if resume else "published_sysupgrade_pair_staged",
            "board_target": package.manifest.board_target,
            "version": package.manifest.version,
            "output_directory": str(output),
            "archive": str(output / archive.name),
            "signature": str(output / signature.name),
            "files": files,
            "archive_signature_status": "signed",
            "manifest_signature_status": "signed",
            "device_contact": "none",
            "network_contact": "none",
            "persistent_install_authorized": False,
            **outcome,
        }
    except (OSError, ValueError, ArtifactInspectionError, NonInstallableArtifactError, tarfile.TarError) as error:
        outcome["partial_output_preserved"] = outcome["output_created"] or outcome.get("existing_output_reused", False)
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise ordinary.CopyError(str(error), outcome) from error
