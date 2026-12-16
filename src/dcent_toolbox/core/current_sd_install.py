# SPDX-License-Identifier: GPL-3.0-only
"""Bind the ordinary SD installer to the signed current-media readers.

Historical image formats retain their separate validators. A current schema
never falls back to those validators after a signature or identity failure.
"""
from __future__ import annotations

import json
import lzma
import os
from pathlib import Path
import re
import struct
import tempfile
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import current_native_release, bm1396_sd_media
try:
    from .b6_signed_profile import TRIAL_CHANNELS, has_stock_profile
except ImportError:
    TRIAL_CHANNELS = frozenset()

    def has_stock_profile(_target: str) -> bool:
        return False
from dcent_toolbox.core import current_sd_update, signed_runtime_image
from dcent_toolbox.core.install_package import _load_release_pubkey_bytes
from dcent_toolbox.core.native_sd_image import _regular, _open_regular, _unique
from dcent_toolbox.core.native_sd_release_names import BM1397_NATIVE_SD_MODEL_DIGESTS, NATIVE_SD_RELEASE_STEMS
from dcent_toolbox.core.native_sd_zip import MAX_NATIVE_IMAGE_BYTES, is_native_pair_zip, read_native_pair_zip
from dcent_toolbox.core.release_pins import lookup_development_successor, lookup_superseded_digest
from dcent_toolbox.core.zynq_native_sd_card import _snapshot

TARGETS = frozenset(current_native_release.TARGETS) | frozenset(bm1396_sd_media.TARGETS)
SCHEMAS = frozenset((current_native_release.SCHEMA, bm1396_sd_media.SCHEMA,
                     current_sd_update.SCHEMA, current_sd_update.PRESERVED_SCHEMA))
RUNTIME_EXPORT = ".runtime-image.json"
RUNTIME_SIGNATURE = ".runtime-image.sig"
SIGNED_NATIVE_PAIR_STATE = "signed_native_sd_pair_verified"
# These five published BM1398 roots share one early-init script. The four
# pinned cards reach only the console in matched Cortex-A9 model boots.
_PUBLISHED_BM1398_CONSOLE_ONLY = {
    "am2-s19": "70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b",
    "am2-s19a": "7fca552e34546162b808235fcca0020d1d222870384de47f092dec9ec5fad59e",
    "am2-s19plus": "479ef5fca2ce6b5c9ac6bb76b37bedfc1d2133ecf7dea2a2c6bc6e9c6d6feade",
    "am2-t19": "5da1e10271f5e7e9ecf412f26eef223f71a6249f9137bbb6e0a1607775297b91",
}
# These four publisher images reach the SD helper, where Linux 4.4.92
# reports an SD-class card with the whole-disk removable flag cleared.
_PUBLISHED_BM1397_CONSOLE_ONLY = {
    "am2-s17p": "90ef9c1e17f2e25a16d48c0c0258f4842eaa9ed0d5183a86a13e63f32ce5c61f",
    "am2-s17plus": "fe81010dec603ea46c18cfbb8857a9d308d3e567fc366f62fbfc56a359892cd7",
    "am2-t17": "528e32a9cea6eb0920edd6076c93d9fe52ccedd2cc52ce6330e8e0c3588b8900",
    "am2-t17plus": "c66fbbfe010f0b0201be6c327339082a7b6ea2273a4b0ccf12b0256120221372",
}
BUNDLE_COMPANIONS = (".manifest.json", RUNTIME_EXPORT, RUNTIME_SIGNATURE,
                     current_sd_update.SOURCE_SUFFIX, current_sd_update.TEMPLATE_SUFFIX,
                     current_sd_update.BACKUP_SUFFIX, ".update.json")


def inspect_current_sd_install(path: Path, target: str, *, version: str | None,
                               channel: str = "beta", discover_version: bool = False,
                               allow_published: bool = False) -> dict | None:
    """Return authenticated current media, or None for a historical schema.

    Trust comes from the same configured/pinned release authority as install
    packages. Inspection and ordinary install accept a published image and
    its detached signature as loose files or one ZIP. When no version is
    specified, the authenticated runtime manifest identifies it. All paths
    check the actual boot files, root, embedded signature and daemon.
    """
    image, published_pair = select_current_sd_input(
        Path(path), target, version=version, channel=channel, discover_version=discover_version,
        allow_published=allow_published or discover_version,
    )
    if image is None:
        return None
    trusted_key = _trusted_key()
    if is_native_pair_zip(image):
        archive = image.absolute()
        member, raw, outer, digest = read_native_pair_zip(archive)
        report = _inspect_native_pair(archive, target, version, channel, trusted_key, raw, outer)
        report["source_archive"] = {"sha256": digest, "image_member": member}
        return report
    if published_pair:
        return _inspect_published_image(image, target, version, channel, trusted_key)
    if version is None:
        version = _signed_runtime_version(image, target, channel, trusted_key)
    pem = trusted_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    # The existing independent readers deliberately accept a key path; use a
    # private, short-lived projection of the already selected trusted authority.
    with tempfile.TemporaryDirectory(prefix="dcent-sd-trust-") as temporary:
        pubkey = Path(temporary) / "release.pub"
        pubkey.write_bytes(pem)
        schema = _manifest_document(image).get("schema")
        reader = (current_sd_update.validate_preserved_current_sd_update if schema == current_sd_update.PRESERVED_SCHEMA else
                  current_sd_update.validate_current_sd_update if schema == current_sd_update.SCHEMA else
                  bm1396_sd_media.validate_bm1396_image if target in bm1396_sd_media.TARGETS else
                  current_native_release.validate_current_native_release)
        return reader(image, target, version=version, channel=channel, pubkey=pubkey)


def _trusted_key() -> Ed25519PublicKey:
    key = _load_release_pubkey_bytes()
    if key is None:
        raise ValueError("no trusted release signing authority configured")
    return Ed25519PublicKey.from_public_bytes(key)


def _current_channel(target, channel):
    # A B6 release reader and media policy must also register the exact target.
    return channel in ("beta", "stable") or (channel in TRIAL_CHANNELS and has_stock_profile(target))


def _published_pair(image: Path, target: str, channel: str, *, names=None) -> bool:
    def exists(suffix):
        if names is not None:
            return image.name + suffix in names
        return os.path.lexists(Path(str(image) + suffix))

    return (target in TARGETS and _current_channel(target, channel) and image.suffix == ".img"
            and exists(".sig") and not any(exists(suffix) for suffix in BUNDLE_COMPANIONS))


def _folder_choice(names: set[str], loose: list[str], target: str, channel: str) -> str | None:
    """Select a file name only. The caller still authenticates the complete image."""
    archives = {name for name in names if name.lower().endswith(".img.zip")}
    if not archives and len(loose) < 2:
        return None
    stem = NATIVE_SD_RELEASE_STEMS.get(target)
    pattern = (
        re.compile(rf"{re.escape(stem)}_(?:{channel}[0-9]{{8}}|v0\.11\.0)\.img")
        if stem and _current_channel(target, channel) else None
    )
    development = f"dcentos-{target}-DEVELOPMENT_ONLY.img" if channel == "beta" else None

    def matching(name: str) -> bool:
        return name == development or bool(pattern and pattern.fullmatch(name))

    matching_loose = {name for name in loose if matching(name)}
    selected = {name for name in archives if matching(name[:-4])}
    if selected:
        releases = matching_loose | {name[:-4] for name in selected}
        if len(releases) == 1:
            # Preserve the ordinary release-file route for the same publication name.
            if matching_loose:
                return next(iter(matching_loose))
            if len(selected) == 1:
                return next(iter(selected))
    elif loose:
        if development not in matching_loose:
            return None
        if len(matching_loose) == 1:
            return development
    elif len(archives) == 1:
        return next(iter(archives))
    raise ValueError("Multiple native SD inputs in this folder. Supply the exact .img or .img.zip path.")


def select_current_sd_input(path: Path, target: str, *, version: str | None,
                            channel: str, allow_published: bool,
                            discover_version: bool = False) -> tuple[Path | None, bool]:
    """Resolve input names before the caller authenticates their contents."""
    image = Path(path)
    if target in TARGETS and image.is_dir():
        if image.is_symlink():
            raise ValueError("native image directory cannot be a symlink")
        names = set(os.listdir(image))
        default_name = "dcentos-sd.img"
        sidecars = (".sig", *BUNDLE_COMPANIONS)
        # Keep the established build output authoritative, including a damaged
        # or interrupted bundle. Alternate names are common in release folders.
        if default_name in names or any(default_name + suffix in names for suffix in sidecars):
            image /= default_name
        else:
            candidates = [name for name in names if name.endswith(".img")
                          and any(name + suffix in names for suffix in sidecars)]
            choice = _folder_choice(names, candidates, target, channel) if allow_published else None
            if choice is not None:
                image /= choice
                if choice.lower().endswith(".zip") and image.is_dir():
                    raise ValueError("Native SD ZIP input must be an ordinary file.")
            elif len(candidates) > 1:
                stem = NATIVE_SD_RELEASE_STEMS.get(target)
                matches = []
                if allow_published and stem and channel in ("beta", "stable"):
                    pattern = rf"{re.escape(stem)}_(?:{channel}[0-9]{{8}}|v0\.11\.0)\.img"
                    matches = [name for name in candidates if re.fullmatch(pattern, name)]
                if len(matches) != 1 or not _published_pair(image / matches[0], target, channel, names=names):
                    raise ValueError("Multiple SD images with sidecars in this folder. Supply the exact .img path.")
                return image / matches[0], True
            elif candidates:
                image /= candidates[0]
    if allow_published and _published_pair(image, target, channel):
        return image, True
    if allow_published and target in TARGETS and is_native_pair_zip(image):
        return image, False
    return _current_image_path(image, target, version=version, channel=channel,
                               discover_version=discover_version), False


def _inspect_published_image(image: Path, target: str, version: str | None,
                             channel: str, key: Ed25519PublicKey) -> dict:
    """Verify the exact published image and its embedded runtime in one snapshot."""
    image = image.absolute()
    raw = _snapshot(image, MAX_NATIVE_IMAGE_BYTES)
    outer = _snapshot(Path(str(image) + ".sig"), 64)
    return _inspect_native_pair(image, target, version, channel, key, raw, outer)


def _inspect_native_pair(image, target, version, channel, key, raw, outer):
    report, _ = _verify_published_snapshot(image, target, version, channel, key, raw, outer)
    return _published_startup_advisory(report)


def _published_startup_advisory(report):
    target = report["board_target"]
    digest = report.get("image_sha256") or ""
    superseded = lookup_superseded_digest(digest)
    if superseded is not None and superseded.board_target == target:
        report["superseded_digest"] = superseded.to_dict()
    if digest == _PUBLISHED_BM1397_CONSOLE_ONLY.get(target):
        report["startup_advisory"] = {
            "evidence_scope": "matched_cortex_a9_model",
            "early_init_exit_code": 1,
            "startup_outcome": "console_only",
            "startup_stop": "sd_removable_flag_check",
        }
        report["message"] = (
            "In the matched Cortex-A9 model, the SD removable flag check stopped early init "
            "with code 1 before mounting DATA. This signed image reached only the maintenance console."
        )
        dev_successor = lookup_development_successor(target)
        successor_digest = dev_successor.sha256 if dev_successor is not None else BM1397_NATIVE_SD_MODEL_DIGESTS.get(target)
        if successor_digest:
            successor_version = dev_successor.version if dev_successor is not None else "0.11.0"
            report["startup_advisory"]["qualified_development_successor"] = {
                "board_target": target,
                "version": successor_version,
                "successor_release_version": "0.11.0",
                "scope": dev_successor.evidence_class if dev_successor is not None else "model_idle_startup_and_management",
                "image_sha256": successor_digest,
            }
            report["message"] += (
                f" The maintained signed {successor_version} development image "
                f"(0.11.0 successor line) for {target} reached "
                "idle startup and management in a separate Cortex-A9 model run."
            )
    elif digest == _PUBLISHED_BM1398_CONSOLE_ONLY.get(target):
        report["startup_advisory"] = {
            "evidence_scope": "matched_cortex_a9_model",
            "early_init_exit_code": 80,
            "startup_outcome": "console_only",
            "qualified_development_successor": {
                "board_target": target,
                "version": "0.11.0",
                "successor_release_version": "0.11.0",
                "scope": "model_idle_startup_and_management",
            },
        }
        report["message"] = (
            "In the matched Cortex-A9 model, this signed image exited early init with code 80 "
            "and reached only the maintenance console. "
            f"A maintained signed 0.11.0 development image for {target} passed "
            "model idle startup and management checks."
        )
    return report


def _verify_published_snapshot(image: Path, target: str, version: str | None, channel: str,
                               key: Ed25519PublicKey, raw: bytes, outer: bytes, *,
                               project_companions: bool = False,
                               historical_recovery: bool = False) -> tuple[dict, dict[str, bytes]]:
    """Authenticate the captured bytes and optionally project local bundle metadata."""
    try:
        key.verify(outer, raw)
        bm1396 = target in bm1396_sd_media.TARGETS
        if bm1396:
            embedded, artifacts, manifest, signature = bm1396_sd_media.inspect_embedded_runtime(
                raw, target, version=version, channel=channel, key=key,
            )
            schema = bm1396_sd_media.SCHEMA
            filesystem_ids = {name: embedded[name] for name in ("root_uuid", "data_uuid")}
            partitions = [{"index": index, "start_sector": start, "sectors": count, "type": kind}
                          for index, (start, count, kind) in enumerate(bm1396_sd_media.PARTITIONS, 1)]
        else:
            reader = current_native_release
            try:
                root, identity, artifacts, geometry, filesystem_ids = reader.native_contents(
                    raw, target, historical_recovery=historical_recovery,
                )
            except TypeError:
                root, identity, artifacts, geometry, filesystem_ids = reader.native_contents(raw, target)
            manifest = root.read(reader.RUNTIME_MANIFEST, 4096)
            signature = root.read(reader.RUNTIME_SIGNATURE, 64)
            expected = signed_runtime_image.manifest_document(manifest)["version"] if version is None else version
            runtime = reader.runtime_identity(root.read(reader.DAEMON, reader.MAX_ELF, links=2),
                                              manifest, signature, target, expected, channel, key,
                                              "board-default", root=root)
            observed = reader.root_policy(root, target, expected, identity,
                                          a7=runtime["manifest_profile"] == signed_runtime_image.PROFILE_A7)
            artifact = "rootfs.ext2" if target in reader.BUNDLED_EXT2_SELECTION_ROOTS else "rootfs.squashfs"
            embedded = {"runtime": observed, "runtime_manifest": runtime, **filesystem_ids,
                        "daemon_selection": reader.bundled_daemon_selection(
                            root, target, root_artifact=reader.pin(artifacts[artifact]))}
            schema = reader.SCHEMA
            partitions = [list(part) for part in geometry]
    except InvalidSignature as error:
        raise ValueError(
            "Published image signature verification failed against the trusted DCENT_OS release key. "
            "Do not bypass signature verification or swap trust keys; verify the artifact lineage, "
            "re-download the official signed release, or follow the SD reinstall/recovery guide."
        ) from error
    except (struct.error, zlib.error, lzma.LZMAError, EOFError) as error:
        raise ValueError("invalid published native SD image: " + str(error)) from error
    report = {"schema": schema, "state": SIGNED_NATIVE_PAIR_STATE,
            "image_path": str(image), "image_bytes": len(raw), "image_sha256": current_native_release.pin(raw)["sha256"],
            "board_target": target, "version": embedded["runtime_manifest"]["version"], "channel": channel,
            "hardware_recipe": "board-default", "qualified_full_candidate": True,
            "release_authentication_verified": True, "independent_boot_and_root_verified": True,
            "physical_qualification": "pending", "requires_sd_present": True, "nand_writes": False,
            "network_contact": "none", "device_contact": "none", **embedded}
    if not project_companions:
        return report, {}
    # Retained-data verification will reconstruct the pristine signed bytes
    # and verify every projected record against them using the usual reader.
    document = {"schema": schema, "board_target": target,
                "target": target + "-sd-standalone" if bm1396 else target,
                "image": image.name, "image_size_bytes": len(raw), "image_sha256": report["image_sha256"],
                "version": report["version"], "channel": channel, "hardware_recipe": "board-default",
                "install_scope": "external_media_boot", "requires_sd_present": True,
                "nand_writes": False, "physical_qualification": "pending", "boot_artifacts_complete": True,
                "artifacts": {name: current_native_release.pin(body) for name, body in artifacts.items()},
                "partitions": partitions, **filesystem_ids}
    return report, {".manifest.json": current_sd_update.encoded(document), ".sig": outer,
                    RUNTIME_EXPORT: manifest, RUNTIME_SIGNATURE: signature}


def _signed_runtime_version(image: Path, target: str, channel: str, key: Ed25519PublicKey) -> str:
    manifest = _snapshot(Path(str(image) + RUNTIME_EXPORT), 4096)
    signature = _snapshot(Path(str(image) + RUNTIME_SIGNATURE), 64)
    try:
        key.verify(signature, manifest)
    except InvalidSignature as error:
        raise ValueError("Runtime manifest signature does not match the trusted release key") from error
    document = signed_runtime_image.manifest_document(manifest)
    if (document["board_target"], document["channel"]) != (target, channel):
        raise ValueError("Signed runtime manifest does not match the expected target and channel")
    return document["version"]


def _current_image_path(path: Path, target: str, *, version: str | None, channel: str,
                        discover_version: bool = False) -> Path | None:
    """Select current-schema inputs; this helper grants no authentication."""
    image = Path(path)
    if image.is_dir():
        if image.is_symlink():
            raise ValueError("native image directory cannot be a symlink")
        image = image / "dcentos-sd.img"
        # Older exact-target AM2 builders use variant-specific filenames.
        # Only genuine absence of BOTH current names may defer to the existing
        # historical validator; present, dangling or malformed names still fail.
        if (version is None and target in TARGETS
                and not os.path.lexists(image)
                and not os.path.lexists(Path(str(image) + ".manifest.json"))):
            return None
    document = _manifest_document(image)
    if document.get("schema") not in SCHEMAS:
        if version is not None:
            raise ValueError("release version selection requires a signed current-media schema")
        return None
    if target not in TARGETS or not _current_channel(target, channel):
        raise ValueError("signed current media requires an exact target and release channel")
    if not version:
        if version is not None or not discover_version:
            raise ValueError("signed current media requires --release-version")
        if not all(os.path.lexists(Path(str(image) + suffix)) for suffix in (RUNTIME_EXPORT, RUNTIME_SIGNATURE)):
            raise ValueError("supply --release-version or both signed runtime files")
    return image


def _manifest_document(image):
    sidecar = Path(str(image) + ".manifest.json")
    before = _regular(sidecar, 1024**2)
    with _open_regular(sidecar, before) as handle:
        document = json.loads(handle.read(1024**2 + 1), object_pairs_hook=_unique)
    if not isinstance(document, dict):
        raise ValueError("native image manifest must be an object")
    return document
