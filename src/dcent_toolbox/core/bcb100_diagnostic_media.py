# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Verify or prepare first-party BCB100 and Mini Miner diagnostic SD files."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.native_sd_image import _open_regular, _regular


TARGET = "bcb100-s19jpro"
DIAGNOSTIC_TARGETS = {TARGET: "BCB100", "bmm100": "BMM 100", "bmm101": "BMM 101"}
IMAGE_BYTES = 181_424_128
SCHEMA = "dcentos.bcb100-qualified-diagnostic-media/v1"
_ORIGINAL_QUALIFICATION = "cd09aa88fe526f44e5c06211d369418667d8233bf6ea5967aa73b6bafc69e5e9"
_SECONDARY_GPT_QUALIFICATION = "3c0a31346ae6a1f0d18272106ca9e3ba16d81e216e75c95b752f622abdd8b4e4"
_SCMI_BOOT_QUALIFICATION = "40439d953dbde8d3ce27b2a80bc89101cc01a7b0cd799f9ad7b9713e7f689ef3"
_WATCHDOG_HANDOFF_QUALIFICATION = "508bf192f3000cf5dae81e5caa5213303722e1cd45f5d554bfe251b7b54404a2"
_SDMMC_PIN_ARBITRATION_QUALIFICATION = "d474ed99762fbf43d07df30e53e542b5c02d3f8e521945a62bc5737fff2f107c"
_ROOT_DEVICE_WAIT_QUALIFICATION = "9a42d3d74a68280fa04bda0c9e9e45950324bc9fac11f97638f7fd107725b348"
_DIAGNOSTIC_SHUTDOWN_QUALIFICATION = "3b722638dc4df671e92eb80cf0d1e30e67ed598ec5c9ffcbcfee293aa2bde786"
_MINI_MINER_QUALIFICATION = "b355501cef75116aa250451775c561063e0dafe5ce0fd5e48120358f8d92d6d6"


@dataclass(frozen=True)
class _QualifiedImage:
    revision: str
    root_partuuid: str
    qualification_sha256: str
    secondary_gpt_recovery: bool = False
    scmi_boot_dependencies_compiled: bool = False
    kernel_watchdog_keepalive_model_verified: bool = False
    sdmmc_pin_arbitration_model_verified: bool = False
    root_device_wait_timeout_seconds: int | None = None
    diagnostic_shutdown_grace_seconds: int | None = None
    target: str = TARGET


_QUALIFIED_IMAGES = {
    "40b3bc80a4596d36666403f4956d5ec86fbacf48a4038949358e1f3cdc548d90": _QualifiedImage(
        "default", "622270f4-ad0c-54a0-b4c4-cca80f3969bc", _ORIGINAL_QUALIFICATION,
    ),
    "bcf6a6f72487555eddc9868055613ce1217c454e18cb1b07cede561a3ee5577e": _QualifiedImage(
        "p03_a12", "be166b3b-6f98-536d-95d1-2f808c6ade38", _ORIGINAL_QUALIFICATION,
    ),
    "df956f3ba1216eb20bac45a5ff783dd53f1bfc9a9fdfedf61af5ffda405f41a6": _QualifiedImage(
        "default", "20841ef6-0ed1-5beb-9af8-01f0da24adc3", _SECONDARY_GPT_QUALIFICATION,
        secondary_gpt_recovery=True,
    ),
    "86f72da0b0c0676f12f9071bfe66e6bd7fa4b8137e12a6ece6569f8808ff594b": _QualifiedImage(
        "p03_a12", "b7710683-7834-5fc2-ba74-29ca28e0b277", _SECONDARY_GPT_QUALIFICATION,
        secondary_gpt_recovery=True,
    ),
    "68495fee7d9712c7b70d293ed3a44403a9f88e792e0b5cc461ff598ed61cfbb2": _QualifiedImage(
        "default", "88a36b5c-4ae0-5aaa-81cf-228a8a12640e", _SCMI_BOOT_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
    ),
    "edd26a2b87705567bf2edb146e2bb00ed75690a6745921601ede1f9a33152c3b": _QualifiedImage(
        "p03_a12", "1bd717ac-06b9-5838-85a3-784f40b8e035", _SCMI_BOOT_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
    ),
    "029a29f129a8e4277f5da07a07634a9feb8c71942e72d57d53d62997e676b4be": _QualifiedImage(
        "default", "1cc1689f-25ef-5b48-ac78-48c2801fe003", _WATCHDOG_HANDOFF_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True,
    ),
    "7b81998f2a3d255fcda49cec827500ae91152156075da1a35469fdcce1925170": _QualifiedImage(
        "p03_a12", "f4fa2efa-fe85-570c-832b-fed7e76594f2", _WATCHDOG_HANDOFF_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True,
    ),
    "2ad0fca063085898ce0b7b828aae898c812ecfc006beaa5cf93dd963ddb58915": _QualifiedImage(
        "default", "481c2e21-bf91-5153-9a61-121c0b5f7ca0", _SDMMC_PIN_ARBITRATION_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True, sdmmc_pin_arbitration_model_verified=True,
    ),
    "66aa45f38004820b7250eebac18fb56eb0e8053da940841e09568d7ae266e82b": _QualifiedImage(
        "p03_a12", "c5f73847-4f12-586b-b1fb-04a5346bc10f", _SDMMC_PIN_ARBITRATION_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True, sdmmc_pin_arbitration_model_verified=True,
    ),
    "f284bc664ebdc175572f2165b13ab57ecfac0c3c3f01964a9cebfbec9c5b2ab4": _QualifiedImage(
        "default", "5f6391ae-155e-5d5f-aba4-f6a5387b4d54", _ROOT_DEVICE_WAIT_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True, sdmmc_pin_arbitration_model_verified=True,
        root_device_wait_timeout_seconds=60,
    ),
    "71530849b8b0923b90c9fa8e98b0fbd60eea6a6df92038ef0ccfd5081f738c62": _QualifiedImage(
        "p03_a12", "95293d24-b908-5f18-884e-18518062b70e", _ROOT_DEVICE_WAIT_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True, sdmmc_pin_arbitration_model_verified=True,
        root_device_wait_timeout_seconds=60,
    ),
    "3cea42d74f90ad2009fe6f4d413a4437e91566b5a18675445efa5abce74daefc": _QualifiedImage(
        "default", "de8a7292-0f06-5b39-aec4-88a4966ce4a2", _DIAGNOSTIC_SHUTDOWN_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True, sdmmc_pin_arbitration_model_verified=True,
        root_device_wait_timeout_seconds=60, diagnostic_shutdown_grace_seconds=10,
    ),
    "a40203e7f9105eeab925d3ef433b081c3b2b25b0cd33b13977edb4a44984e6c1": _QualifiedImage(
        "p03_a12", "f4406f1f-c638-59ee-90d9-1397cc7baa76", _DIAGNOSTIC_SHUTDOWN_QUALIFICATION,
        secondary_gpt_recovery=True, scmi_boot_dependencies_compiled=True,
        kernel_watchdog_keepalive_model_verified=True, sdmmc_pin_arbitration_model_verified=True,
        root_device_wait_timeout_seconds=60, diagnostic_shutdown_grace_seconds=10,
    ),
    "4793b9bddf0cb864fc3b984d56bb72320388ad2e1f8611059b430c89d906aa4e": _QualifiedImage(
        "default", "0445c715-54c9-5f2a-9c4d-ef692140c5af", _MINI_MINER_QUALIFICATION,
        scmi_boot_dependencies_compiled=True, root_device_wait_timeout_seconds=60,
        diagnostic_shutdown_grace_seconds=10, target="bmm100",
    ),
    "f32c30f61e173e96a0a4dda9042313c96139759768d53df0badee140d0dda315": _QualifiedImage(
        "p03_a12", "1b5d080f-4b62-5c2b-a178-79020877cdb5", _MINI_MINER_QUALIFICATION,
        scmi_boot_dependencies_compiled=True, root_device_wait_timeout_seconds=60,
        diagnostic_shutdown_grace_seconds=10, target="bmm100",
    ),
    "f29434b365d2b4c35eca37cd8a031a12d6d5a95b10e7a710257a727d9709c36f": _QualifiedImage(
        "default", "79bc0aeb-bd4b-562c-9bca-d886e92b7187", _MINI_MINER_QUALIFICATION,
        scmi_boot_dependencies_compiled=True, root_device_wait_timeout_seconds=60,
        diagnostic_shutdown_grace_seconds=10, target="bmm101",
    ),
}


def _qualified_report(image: Path, size: int, digest: str, target: str = TARGET) -> dict:
    profile = _QUALIFIED_IMAGES.get(digest)
    if size != IMAGE_BYTES or profile is None or profile.target != target:
        raise ValueError(f"Image bytes differ from the qualified {DIAGNOSTIC_TARGETS[target]} diagnostic images")
    return {
        "schema": SCHEMA if target == TARGET else "dcentos.bmm-qualified-diagnostic-media/v1",
        "state": "qualified_diagnostic_image_verified",
        "board_target": target,
        "board_revision": profile.revision,
        "image_path": str(image),
        "image_bytes": size,
        "image_sha256": digest,
        "root_partuuid": profile.root_partuuid,
        "boot_medium": "sd",
        "runtime": "read-only-diagnostic",
        "qualification_sha256": profile.qualification_sha256,
        "qualified_model_scope": ["u_boot_sandbox_handoff", "cortex_a7_direct_linux"],
        "secondary_gpt_recovery_model_verified": profile.secondary_gpt_recovery,
        "scmi_boot_dependencies_compiled": profile.scmi_boot_dependencies_compiled,
        "kernel_watchdog_keepalive_model_verified": profile.kernel_watchdog_keepalive_model_verified,
        "sdmmc_pin_arbitration_model_verified": profile.sdmmc_pin_arbitration_model_verified,
        "root_device_wait_timeout_seconds": profile.root_device_wait_timeout_seconds,
        "diagnostic_shutdown_grace_seconds": profile.diagnostic_shutdown_grace_seconds,
        "physical_boot_verified": False,
        "release_signature_verified": False,
        "block_device_write_authorized": False,
    }


def inspect_diagnostic_media(image: Path, *, target: str = TARGET) -> dict:
    """Match the complete ordinary file against the reviewed model artifacts."""
    image = ordinary._canonical(image)
    before = _regular(image, IMAGE_BYTES)
    if before.st_size != IMAGE_BYTES:
        raise ValueError(f"Expected a {IMAGE_BYTES}-byte qualified {DIAGNOSTIC_TARGETS[target]} diagnostic image")
    digest = hashlib.sha256()
    total = 0
    with _open_regular(image, before) as stream:
        opened = os.fstat(stream.fileno())
        for chunk in iter(lambda: stream.read(1024**2), b""):
            total += len(chunk)
            if total > IMAGE_BYTES:
                raise ValueError("Diagnostic image grew during inspection")
            digest.update(chunk)
        closed = os.fstat(stream.fileno())
        named = image.lstat()
        # Compare ctime within the held API. lstat and fstat may expose
        # different ctime semantics on Windows.
        fields = ("st_mode", "st_nlink", "st_size", "st_mtime_ns")
        if (total != IMAGE_BYTES or closed.st_ctime_ns != opened.st_ctime_ns
                or not os.path.samestat(closed, named) or image.resolve() != image
                or any(getattr(opened, key) != getattr(closed, key)
                       or getattr(closed, key) != getattr(named, key) for key in fields)):
            raise ValueError("Diagnostic image identity changed during inspection")
    return _qualified_report(image, total, digest.hexdigest(), target)


def diagnostic_copy_destination(output: Path) -> Path:
    output = ordinary._canonical(output)
    if not output.parent.is_dir() or output.exists():
        raise ValueError("Choose a new diagnostic output directory under an existing parent")
    return output


def copy_diagnostic_media(image: Path, output: Path, *, target: str = TARGET) -> dict:
    """Prepare one sparse ordinary image and verify every output byte."""
    publication = {
        "accepted": False, "output_created": False, "full_output_readback": False,
        "directory_fsync_completed": False, "parent_fsync_completed": False,
    }
    try:
        if not ordinary._backend_available():
            raise ValueError("Diagnostic image preparation uses the Linux anchored-file backend. "
                             "Use --dry-run for source verification.")
        image = ordinary._canonical(image)
        output = diagnostic_copy_destination(output)
        with ordinary._resources() as resources:
            source_directory = ordinary._Directory(image.parent)
            resources.append(source_directory)
            source = ordinary._File(source_directory, image.name, IMAGE_BYTES)
            resources.append(source)
            verified = _qualified_report(image, source.size, source.sha, target)
            source.check()

            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Choose an owned output parent without group or world write permission")
            parent.check()
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
            publication["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)

            prefix = "bcb100" if target == TARGET else target
            name = f"{prefix}-{verified['board_revision']}-diagnostic.img"
            ordinary._write(directory, name, source.chunks())
            copied = ordinary._File(directory, name, IMAGE_BYTES)
            resources.append(copied)
            if (copied.size, copied.sha) != (source.size, source.sha):
                raise ValueError("Complete diagnostic output readback differs from its verified source")
            publication["full_output_readback"] = True
            os.fsync(directory.fd)
            publication["directory_fsync_completed"] = True
            os.fsync(parent.fd)
            publication["parent_fsync_completed"] = True
            source.check()
            copied.check()
            if set(os.listdir(directory.fd)) != {name}:
                raise ValueError("Diagnostic output directory contains unexpected files")
        publication["accepted"] = True
        return {**verified, "output_directory": str(output), "output_image": str(output / name),
                "publication": publication}
    except (OSError, ValueError) as error:
        publication["partial_output_preserved"] = publication["output_created"]
        if isinstance(error, ordinary.CopyError):
            publication["failure_details"] = error.outcome
        raise ordinary.CopyError(str(error), publication) from error
