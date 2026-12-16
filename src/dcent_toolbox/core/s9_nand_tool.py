# SPDX-License-Identifier: GPL-3.0-only
"""Resolve a source-bound static S9 helper on Linux or from a retained bundle.

Windows operators can set DCENT_S9_NAND_TOOL_BUNDLE to the directory created
by build_bundle on a build host. No compiler is assumed to exist universally.
"""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[1] / "_s9_install/s9_nand_window.c"
NAME = "s9-nand-window-armv7"
# Retained executables require an app-reviewed pair, not a self-authored
# manifest. A fresh controlled compiler invocation has separate causality.
# WP-39 source (2e41faa02d45ab0033e2c91bdfb15acfc21c46042212bbcf3bd962ed6ed4b481)
# double-built byte-identically with arm-linux-gnueabihf-gcc 15.2.0 and pinned below.
REVIEWED_BUILDS = {
    ("4aee0c938052cf9835937b08748a92b5bb56343bc09e49f5ec31a4a2727e1663",
     "191b1d7b1c933980fcb7b29fa3f1f11f4cb10d00614d90bc18ebcb809bbd7da0"),
    ("c492eccbc25417ade0ee39abddfce30326b93e5693fd5b0e75c5e94b1640d1bd",
     "025c403dbda0705eeadd0ad88823a405c778a4bd09756637e2c222175e2e114b"),
    ("cdea04b7c8014b32dcb378951046d16f0618d6ed3a616089f2007eb8ebd973ea",
     "adeb2ef6935ec8aebd2ff246aaf56d939c8cfdbf1edf46e7b3ba62ab2b8c58aa"),
    ("5a8bb0f9621d77c2044e9162daeb00991c2b83702f436e19305edfd0b9eacb62",
     "15b51b84ec579cbf0fbc397c7bc05f98394e003ebe00cbf3e8deef50a9a4a8fe"),
    ("2e41faa02d45ab0033e2c91bdfb15acfc21c46042212bbcf3bd962ed6ed4b481",
     "5fd9609e2edc1bae44b73e556418dc21820b01594556bc06879649f7ea3ae83c"),
}

def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def _arm_static(data: bytes) -> None:
    if len(data)<52 or data[:6]!=b"\x7fELF\x01\x01" or struct.unpack_from("<H",data,18)[0]!=40:
        raise ValueError("S9 helper must be ARM ELF32 little endian")
    offset=struct.unpack_from("<I",data,28)[0]
    size,count=struct.unpack_from("<HH",data,42)
    if size!=32 or not count or offset+size*count>len(data) or any(
        struct.unpack_from("<I",data,offset+i*size)[0] in (2,3) for i in range(count)):
        raise ValueError("S9 helper must be a static executable without interpreter")

def verify_bundle(path: Path) -> bytes:
    receipt=json.loads((path/"manifest.json").read_text())
    target=path/NAME
    if target.is_symlink() or not target.is_file():
        raise ValueError("S9 helper bundle executable missing or symlinked")
    data=target.read_bytes()
    if receipt!={"schema":"dcent.s9-nand-window.v1", "source_sha256":_sha(SOURCE.read_bytes()),
                 "executable_sha256":_sha(data)}:
        raise ValueError("S9 helper bundle differs from its source/build receipt")
    if (receipt["source_sha256"],receipt["executable_sha256"]) not in REVIEWED_BUILDS:
        raise ValueError("S9 prebuilt executable/source pair has not been reviewed")
    _arm_static(data)
    return data

def build_bundle(path: Path, compiler: str="arm-linux-gnueabihf-gcc") -> bytes:
    resolved=shutil.which(compiler)
    if not resolved:
        raise ValueError("S9 bounded NAND helper unavailable: supply DCENT_S9_NAND_TOOL_BUNDLE from a build host")
    path.mkdir(parents=True,exist_ok=True)
    source_sha=_sha(SOURCE.read_bytes())
    subprocess.run([resolved,"-std=c11","-O2","-Wall","-Wextra","-Werror","-static",
                    "-march=armv7-a","-mfpu=vfpv3-d16","-mfloat-abi=hard",str(SOURCE),"-o",str(path/NAME)],
                   check=True,capture_output=True)
    data=(path/NAME).read_bytes(); _arm_static(data)
    if source_sha!=_sha(SOURCE.read_bytes()):
        raise ValueError("S9 helper source changed during compilation")
    (path/"manifest.json").write_text(json.dumps({"schema":"dcent.s9-nand-window.v1",
        "source_sha256":source_sha,"executable_sha256":_sha(data)})+"\n")
    return data

def resolve_tool(bundle: Path | None=None) -> bytes:
    supplied=bundle or os.environ.get("DCENT_S9_NAND_TOOL_BUNDLE")
    if supplied:
        return verify_bundle(Path(supplied))
    if (SOURCE.parent/NAME).exists():
        return verify_bundle(SOURCE.parent)
    with tempfile.TemporaryDirectory(prefix="dcent-s9-nand-build-") as directory:
        return build_bundle(Path(directory))
