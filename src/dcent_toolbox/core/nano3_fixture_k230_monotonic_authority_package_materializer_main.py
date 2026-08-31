# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fixed privileged entrypoint for Nano 3 authority package activation."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Sequence, TextIO

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package_materializer import (
    Nano3FixtureK230MonotonicAuthorityMaterializedPackage,
    activate_nano3_fixture_k230_monotonic_authority_package,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_LAUNCHER = (
    b"#!/usr/bin/python3 -I\n"
    b"from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_"
    b"package_materializer_main import main\n"
    b"raise SystemExit(main())\n"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_USAGE_EXIT = 64
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_RUNTIME_EXIT = 70


Nano3FixtureK230MonotonicAuthorityMaterializerActivation = Callable[
    ...,
    Nano3FixtureK230MonotonicAuthorityMaterializedPackage,
]


def build_nano3_fixture_k230_monotonic_authority_materializer_launcher() -> bytes:
    """Return the byte-exact launcher embedded in the immutable base image."""

    return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_LAUNCHER


def main(
    argv: Sequence[str] | None = None,
    *,
    _filesystem_root: Path = Path("/"),
    _activate: Nano3FixtureK230MonotonicAuthorityMaterializerActivation = (
        activate_nano3_fixture_k230_monotonic_authority_package
    ),
    _stdout: TextIO | None = None,
    _stderr: TextIO | None = None,
) -> int:
    """Activate the fixed production input or return one fail-closed exit."""

    selected = list(sys.argv[1:] if argv is None else argv)
    output = sys.stdout if _stdout is None else _stdout
    error = sys.stderr if _stderr is None else _stderr
    if selected:
        print("nano3 authority materializer: no arguments are accepted", file=error)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_USAGE_EXIT
    if not isinstance(_filesystem_root, Path) or not _filesystem_root.is_absolute():
        print("nano3 authority materializer: filesystem root is invalid", file=error)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_RUNTIME_EXIT
    if not callable(_activate):
        print("nano3 authority materializer: activation factory is invalid", file=error)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_RUNTIME_EXIT
    try:
        materialized = _activate(filesystem_root=_filesystem_root)
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            print("nano3 authority materializer: activation interrupted", file=error)
        else:
            print(f"nano3 authority materializer failed closed: {exc}", file=error)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_RUNTIME_EXIT
    print(
        "nano3 authority package materialized "
        f"sha256={materialized.package_sha256} files={len(materialized.files)}",
        file=output,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_LAUNCHER",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_USAGE_EXIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_RUNTIME_EXIT",
    "Nano3FixtureK230MonotonicAuthorityMaterializerActivation",
    "build_nano3_fixture_k230_monotonic_authority_materializer_launcher",
    "main",
]
