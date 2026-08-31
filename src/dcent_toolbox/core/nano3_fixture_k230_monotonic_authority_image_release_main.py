# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline CLI for compiling one package-signable authority image profile."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Sequence

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_profile import (
    canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_release import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_MAX_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_MAX_BYTES,
    Nano3FixtureK230MonotonicAuthorityImageReleaseError,
    compile_nano3_fixture_k230_monotonic_authority_image_profile,
    parse_nano3_fixture_k230_monotonic_authority_image_qualification,
    parse_nano3_fixture_k230_monotonic_authority_image_release_identity,
)


def _read_regular(path: Path, maximum: int, context: str) -> bytes:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"{context} is unavailable: {path}"
        ) from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > maximum:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"{context} must be a bounded real regular file"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    try:
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_size > maximum
            or (opened.st_dev, opened.st_ino) != (metadata.st_dev, metadata.st_ino)
        ):
            raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
                f"{context} changed before it was opened"
            )
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            value = stream.read(maximum + 1)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"{context} cannot be read: {path}"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(value) != metadata.st_size or len(value) > maximum:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"{context} changed while it was read"
        )
    return value


def compile_nano3_authority_image_profile_files(
    *, identity_path: Path, qualification_path: Path, output_path: Path
) -> bytes:
    identity = parse_nano3_fixture_k230_monotonic_authority_image_release_identity(
        _read_regular(
            identity_path,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_RELEASE_IDENTITY_MAX_BYTES,
            "authority image release identity",
        )
    )
    qualification = parse_nano3_fixture_k230_monotonic_authority_image_qualification(
        _read_regular(
            qualification_path,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_IMAGE_QUALIFICATION_MAX_BYTES,
            "physical authority image qualification",
        )
    )
    profile = compile_nano3_fixture_k230_monotonic_authority_image_profile(
        release_identity=identity,
        qualification=qualification,
    )
    payload = canonical_nano3_fixture_k230_monotonic_authority_image_profile_bytes(
        profile
    )

    parent = output_path.parent
    try:
        parent_metadata = parent.lstat()
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"output parent is unavailable: {parent}"
        ) from exc
    if not stat.S_ISDIR(parent_metadata.st_mode) or parent.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            "output parent must be a real directory"
        )
    if output_path.exists() or output_path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
            f"refusing to replace existing profile output: {output_path}"
        )

    descriptor = -1
    temporary_name = ""
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{output_path.name}.", dir=parent
        )
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        if output_path.exists() or output_path.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
                f"refusing to replace existing profile output: {output_path}"
            )
        try:
            os.link(temporary_name, output_path)
        except FileExistsError as exc:
            raise Nano3FixtureK230MonotonicAuthorityImageReleaseError(
                f"refusing to replace existing profile output: {output_path}"
            ) from exc
        os.unlink(temporary_name)
        temporary_name = ""
        os.chmod(output_path, 0o444)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if temporary_name:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
    return payload


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m dcent_toolbox.core."
        "nano3_fixture_k230_monotonic_authority_image_release_main",
        description=(
            "Compile a canonical production authority image profile from one "
            "verified release identity and one physical qualification."
        ),
    )
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--qualification", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        payload = compile_nano3_authority_image_profile_files(
            identity_path=args.identity,
            qualification_path=args.qualification,
            output_path=args.output,
        )
    except Nano3FixtureK230MonotonicAuthorityImageReleaseError as exc:
        parser.error(str(exc))
    summary = {
        "output": str(args.output.resolve()),
        "profile_bytes": len(payload),
        "profile_sha256": hashlib.sha256(payload).hexdigest(),
        "schema": "dcent.nano3.fixture-k230-monotonic-authority-image-profile.v4",
    }
    print(json.dumps(summary, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["compile_nano3_authority_image_profile_files", "main"]
