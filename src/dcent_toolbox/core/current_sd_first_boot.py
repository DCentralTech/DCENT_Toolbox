# SPDX-License-Identifier: GPL-3.0-only
"""Prepare operator pool/network data beside unchanged signed native firmware.

Only ordinary host files are opened. The original publisher signature still
authenticates the reconstructed pristine image; it never authenticates these
operator settings. The independent retained-data reader owns admission.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit

from . import current_sd_copy as custody
from . import current_sd_install as install
from . import current_sd_update as media
from . import current_sd_update_prepare as update
from . import bm1396_sd_media
from .am2_install_network import static_network, stock_network
from .config_migration import POOL_SOURCE_FIRMWARES, migrate_config
from .current_am2_sd_layout import BM1398_DEFAULTS
from .native_sd_image import _unique
from .retained_stock_zynq_sd_data import TARGETS as EXT2_TARGETS
from .sparse_output import write_sparse_chunks

PRESERVED_DATA_TARGETS = EXT2_TARGETS | frozenset(bm1396_sd_media.TARGETS)

PROFILE = "dcentos.toolbox.current-sd-first-boot/v1"
SUPERVISOR = {"bytes": 33864, "sha256":
              "cb1e67afca4317c959e1158503be8e39f38eba23ded019108ab642b41140d9cf"}
BM1398_SUPERVISOR = {"bytes": 33980, "sha256":
                     "17a977db873e7309cdb010043045494731eafef06b9e78cbfa5c9df7cdaff42d"}
NETWORK = {"bytes": 9322, "sha256":
           "f07df14b949cf23b3a4334becbf21b127771e30599b1a9ca4e44dd4625d0326a"}
PREVIOUS_NETWORK = {"bytes": 9322, "sha256":
                    "1fd5d8d628cb73eb5a3a117c35a515c600d434f2523f78fb2b02898c082df172"}
# These published 0.9.0 SquashFS roots share the earlier /data consumers.
PUBLISHED_090_TARGETS = frozenset(BM1398_DEFAULTS) | frozenset({
    "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
})
PUBLISHED_090_SUPERVISOR = {"bytes": 33852, "sha256":
                           "6913c41c78c22b47079097ccf843a3a90970736117f928fc423ac28315a46663"}
LEGACY_NETWORK = {"bytes": 9079, "sha256":
                  "6dc692692f4fa8fc6b8e69a88f2bc5a55665e021279b7591fe806e4154770807"}


def _input(path, resources):
    path = custody._canonical(path)
    directory = custody._Directory(path.parent)
    resources.append(directory)
    held = custody._File(directory, path.name, 128 * 1024)
    resources.append(held)
    return held, b"".join(held.chunks())


def _pool_config(default, raw, firmware, *, a7=None, target=None, version=None):
    """Change pool credentials only; retain every signed non-pool setting."""
    from dcent_toolbox.backends.braiinsos import _apply_braiins_toml_value

    if a7 is None:
        a7 = (
            media.current_native_release._is_a7_version(version)
            if version is not None
            else False
        )

    try:
        text = raw.decode("utf-8")
        if firmware in ("stock", "vnish"):
            json.loads(text, object_pairs_hook=_unique)
        else:
            media.current_native_release.tomllib.loads(text)
        migrated = migrate_config(text, firmware)
        base = default.decode("utf-8")
        original = media.current_native_release.tomllib.loads(base)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ValueError("Invalid source pool configuration") from error
    if not 1 <= len(migrated.pools) <= 3:
        if firmware == "epic" and migrated.warnings:
            raise ValueError(migrated.warnings[0])
        raise ValueError("First-boot pool import needs one to three distinct pool endpoints")
    redacted_slots = migrated.redacted_password_slots
    if redacted_slots:
        slots = ", ".join(map(str, redacted_slots))
        raise ValueError(
            f"Pool password is redacted in slot(s) {slots}. "
            "Supply the original password before preparing media."
        )
    if original.get("mining", {}).get("enabled") is not a7:
        raise ValueError("First-boot provisioning requires the exact signed mining intent")
    expected = copy.deepcopy(original)
    table = expected.setdefault("pool", {})
    # A pristine default with a separate SV2 route or preconfigured failover
    # needs its own translation policy; never silently retain a second route.
    if any(name in table for name in ("failover1", "failover2", "sv2_url")):
        raise ValueError("Signed default already selects additional pool routes")
    for index, pool in enumerate(migrated.pools):
        try:
            endpoint = urlsplit(pool.url)
            host = endpoint.hostname or ""
            if ":" in host:
                ipaddress.IPv6Address(host)
                host_valid = "%" not in host  # Native V1 URLs do not accept scope identifiers.
            else:
                host_valid = all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
                                 for label in host.split("."))
            valid = (endpoint.scheme in ("stratum+tcp", "stratum+ssl", "stratum+tls")
                     and pool.url.startswith(endpoint.scheme + "://") and host_valid
                     and endpoint.port and "@" not in endpoint.netloc and not endpoint.username
                     and not endpoint.password and not endpoint.query and not endpoint.fragment
                     and endpoint.path == ""
                     and all(not char.isspace() for char in pool.url))
        except ValueError:
            valid = False
        if not valid or any(len(value.encode("utf-8")) > 4096 or "\0" in value
                            for value in (pool.url, pool.worker, pool.password)):
            raise ValueError("Pool endpoint needs an explicit V1 host/port and bounded credentials")
        section = "pool" if index == 0 else "pool.failover" + str(index)
        values = {"url": pool.url, "worker": pool.worker, "password": pool.password}
        destination = table if index == 0 else table.setdefault("failover" + str(index), {})
        destination.update(values)
        for key, value in values.items():
            # JSON surrogate pairs are not TOML Unicode scalar escapes. Emit
            # scalar UTF-8, but escape DEL and Python's extra line separators
            # so the preserving line editor never splits a credential.
            encoded = json.dumps(value, ensure_ascii=False).translate({
                0x7f: r"\u007f", 0x85: r"\u0085", 0x2028: r"\u2028", 0x2029: r"\u2029"})
            base = _apply_braiins_toml_value(base, section + "." + key, encoded)
            if base is None:
                raise ValueError("Could not retain signed configuration while importing pools")
    if media.current_native_release.tomllib.loads(base) != expected:
        raise ValueError("Pool import changed another signed configuration field")
    warnings = migrated.warnings if firmware == "epic" else migrated.pool_password_warnings
    return base.encode("utf-8"), len(migrated.pools), warnings


def _observe(path, target, version, channel, pools, firmware, network, network_format, dhcp, resources):
    if firmware not in POOL_SOURCE_FIRMWARES:
        raise ValueError("Choose a supported explicit source pool dialect")
    if network_format not in ("static", "stock"):
        raise ValueError("Choose static or stock network data")
    if network is not None and dhcp:
        raise ValueError("Choose a network input file or explicit DHCP")
    if pools is None and network is None and not dhcp:
        raise ValueError("Choose pool settings, network settings or explicit DHCP")
    image, _ = install.select_current_sd_input(
        path, target, version=version, channel=channel, allow_published=True,
        discover_version=version is None)
    if image is None:
        raise ValueError("First-boot provisioning needs the pristine signed release")
    image = custody._canonical(image)
    files, source, companions, checked = custody._capture_pristine_release(
        image, target, version, channel, resources,
        non_pristine_error="First-boot provisioning needs the pristine signed release; preserve existing settings with sdcard native update")
    version = checked["version"]
    document = json.loads(companions[".manifest.json"], object_pairs_hook=_unique)
    offset = media.data_bounds(source, document)
    _fs, _report, names = media.data_reader(
        source[offset:offset + media.DATA_BYTES], checked["data_uuid"], target=target)
    if set(names) != {b"", b"lost+found"}:
        raise ValueError("First-boot provisioning never overwrites existing operator data")
    preserved = target in PRESERVED_DATA_TARGETS
    daemon_selection = checked.get("daemon_selection") if preserved else None
    if preserved and daemon_selection is None:
        raise ValueError("This signed release has no audited ext2 first-boot daemon selection")
    owner = bm1396_sd_media if checked["schema"] == bm1396_sd_media.SCHEMA else media.current_native_release
    root = owner.native_contents(source, target)[0]
    bodies, contracts, inputs, count = {}, {}, [], 0
    pool_warnings = []
    published_090 = version == "0.9.0" and target in PUBLISHED_090_TARGETS
    if pools is not None:
        name = "etc/init.d/S82dcentrald"
        supervisor = media.pin(root.read(name))
        if not (supervisor == SUPERVISOR
                or (target in BM1398_DEFAULTS and supervisor == BM1398_SUPERVISOR)
                or (published_090 and supervisor == PUBLISHED_090_SUPERVISOR)
                or (preserved and daemon_selection["supervisor"] == {"path": name, **supervisor})):
            raise ValueError("This signed release has no audited first-boot pool consumer")
        held, raw = _input(pools, resources)
        inputs.append(held)
        bodies[b"dcentrald.toml"], count, pool_warnings = _pool_config(
            root.read("etc/dcentrald.toml"), raw, firmware,
            a7=checked["runtime_manifest"]["manifest_profile"] == "dcentos-runtime-image/v2")
        contracts["pool_consumer"] = supervisor
    if network is not None or dhcp:
        name = "etc/init.d/S40network"
        consumer = media.pin(root.read(name))
        if consumer not in (NETWORK, PREVIOUS_NETWORK) and not ((preserved or published_090) and consumer == LEGACY_NETWORK):
            raise ValueError("This signed release has no audited first-boot network consumer")
        root.executable(name)
        if dhcp:
            normalized = b""
        else:
            held, raw = _input(network, resources)
            inputs.append(held)
            if network_format == "stock":
                normalized, _fields = stock_network(raw)
            else:
                normalized, _fields = static_network(raw)
        bodies[b"network/static"] = normalized
        contracts["network_consumer"] = consumer
    plan = {"profile": PROFILE, "state": "first_boot_settings_reviewed", "board_target": target,
            "version": version, "channel": channel, "image_path": str(image),
            "source_files": [item.row() for item in files],
            "operator_inputs": [item.row() for item in inputs],
            "operator_files": {name.decode(): media.pin(body) for name, body in bodies.items()},
            "pool_count": count, "pool_source_firmware": firmware if pools else None,
            "network_mode": ("dhcp" if not bodies[b"network/static"] else "static")
                            if b"network/static" in bodies else "signed_default",
            "data_offset": offset, "data_uuid": checked["data_uuid"], "consumers": contracts,
            "mining_enabled_changed": False, "hardware_settings_imported": False,
            "operator_data_publisher_authenticated": False, "device_contact": "none",
            "physical_qualification": "pending"}
    if "source_format" in checked:
        plan["source_format"] = checked["source_format"]
    if "source_archive" in checked:
        plan["source_archive"] = checked["source_archive"]
    if pool_warnings:
        plan["pool_import_warnings"] = pool_warnings
    if preserved:
        plan["daemon_selection"] = daemon_selection
    custody._check_release_inputs(files, inputs, plan)
    return plan, files, inputs, source, companions, bodies


def _provision_data(data, identity, bodies, *, target=None):
    missing = [tool for tool in ("debugfs", "e2fsck") if not update.shutil.which(tool)]
    if missing:
        raise ValueError("First-boot preparation needs Linux e2fsprogs: " + ", ".join(missing))
    before_fs, _report, before = media.data_reader(data, identity, target=target)
    with tempfile.TemporaryDirectory(prefix="dcent-first-boot-") as temporary:
        directory = Path(temporary)
        image = directory / "data.ext4"
        with image.open("xb") as stream:
            image.chmod(0o600)
            write_sparse_chunks(stream, (data,))
        commands = []
        if b"network/static" in bodies:
            commands += ["mkdir /network", "set_inode_field /network mode 040700",
                         "set_inode_field /network uid 0", "set_inode_field /network gid 0"]
        for index, (name, body) in enumerate(sorted(bodies.items())):
            host = directory / ("setting-" + str(index))
            host.write_bytes(body)
            host.chmod(0o600)
            destination = "/" + name.decode("ascii")
            commands += ["write " + host.name + " " + destination,
                         "set_inode_field " + destination + " mode 0100600",
                         "set_inode_field " + destination + " uid 0",
                         "set_inode_field " + destination + " gid 0"]
        script = directory / "settings.debugfs"
        script.write_text("\n".join(commands) + "\n", encoding="ascii")
        script.chmod(0o600)
        runs = [update._run_tool("debugfs", image, ["-w", "-f", script.name], directory, cwd=directory),
                update._run_tool("e2fsck", image, ["-f", "-n"], directory)]
        changed = image.read_bytes()
    fs, _report, after = media.data_reader(changed, identity, require_bundled=True, target=target)
    extra = set(bodies) | ({b"network"} if b"network/static" in bodies else set())
    if set(after) != set(before) | extra:
        raise ValueError("First-boot editor changed another data path")
    for name, old in before.items():
        expected = dict(old)
        if not name:
            expected["sha256"] = after[name]["sha256"]
            expected["nlink"] += b"network" in extra
        if after[name] != expected or (name and before_fs.inode(old["inode"]) != fs.inode(old["inode"])):
            raise ValueError("First-boot editor changed existing data metadata or content")
    for name in extra:
        row = after[name]
        directory = name == b"network"
        if (row["kind"], row["mode"], row["uid"], row["gid"], row["nlink"]) != (
                0x4000 if directory else 0x8000, 0o700 if directory else 0o600, 0, 0, 2 if directory else 1):
            raise ValueError("First-boot settings ownership/mode/type differs")
        if not directory and fs.content(row["inode"])[1] != bodies[name]:
            raise ValueError("First-boot settings readback differs")
    return changed, runs


def prepare_first_boot(path, target, *, version=None, channel="beta", pools=None, source_firmware="stock",
                       network=None, network_format="static", dhcp=False, output=None, expected=None):
    """Review or publish a fresh ordinary bundle, with no card/device writes."""
    custody._require_backend()
    outcome = {"accepted": False, "output_created": False, "release_input_written": False,
               "operator_input_written": False, "physical_media_written": False}
    try:
        with custody._resources() as resources:
            plan, files, inputs, source, companions, bodies = _observe(
                path, target, version, channel, pools, source_firmware, network, network_format, dhcp, resources)
            version = plan["version"]
            if expected is not None and expected != plan:
                raise ValueError("First-boot release or operator settings changed since review")
            if output is None:
                return plan
            output = custody._canonical(output)
            if any(output == item.path.parent or item.path.parent in output.parents for item in files + inputs):
                raise ValueError("First-boot output must be outside original input folders")
            parent = custody._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            if info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Choose an owned output parent without group or world write permission")
            offset = plan["data_offset"]
            replacement, runs = _provision_data(
                source[offset:offset + media.DATA_BYTES], plan["data_uuid"], bodies, target=target)
            pristine = media.compress(source[offset:offset + media.DATA_BYTES])
            derived = source[:offset] + replacement + source[offset + media.DATA_BYTES:]
            image = Path(plan["image_path"]).with_name(custody.source_image_name(plan))
            manifest = companions.pop(".manifest.json")
            document = {"schema": media.SCHEMA, "board_target": target, "image": image.name,
                        "image_size_bytes": len(derived), "image_sha256": media.pin(derived)["sha256"],
                        "version": version, "channel": channel, "selected_daemon": "bundled",
                        "operator_data_publisher_authenticated": False,
                        "source": {"image": media.pin(source), "manifest": media.pin(manifest),
                                   "pristine_data_gzip": media.pin(pristine)},
                        "data": {"offset": offset, **media.pin(replacement), "uuid": plan["data_uuid"]}}
            if target in PRESERVED_DATA_TARGETS:
                fs, _report, names = media.data_reader(replacement, plan["data_uuid"], target=target)
                data_selection = media.retained_daemon_selection(fs, names)
                if data_selection is None:
                    raise ValueError("First-boot data cannot change the authenticated daemon selection")
                document.update(schema=media.PRESERVED_SCHEMA, data_policy=media.DATA_POLICY,
                                daemon_selection=plan["daemon_selection"], data_selection=data_selection)
            else:
                document["prior_override"] = None
            contents = {"": derived, ".manifest.json": media.encoded(document),
                        media.SOURCE_SUFFIX: manifest, media.TEMPLATE_SUFFIX: pristine,
                        **companions}
            custody._check_release_inputs(files, inputs, plan)
            parent.check()
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
            outcome["output_created"] = True
            directory = custody._Directory(output, parent=parent)
            resources.append(directory)
            for suffix, body in contents.items():
                custody._write(directory, image.name + suffix, (body,))
            checked = install.inspect_current_sd_install(output / image.name, target, version=version, channel=channel)
            if not checked or checked["image_sha256"] != document["image_sha256"]:
                raise ValueError("Independent first-boot image readback differs")
            result = dict(plan, state="signed_current_sd_first_boot_prepared", output_directory=str(output),
                          output_image=str(output / image.name), output_image_sha256=document["image_sha256"],
                          firmware_bytes_preserved=True, original_release_preserved=True,
                          operator_settings_readback_verified=True, tool_runs=runs, inspection=checked)
            receipt = image.name + ".first-boot.json"
            custody._write(directory, receipt, (media.encoded(result),))
            os.fsync(directory.fd)
            os.fsync(parent.fd)
            directory.check()
            if set(os.listdir(directory.fd)) != {image.name + suffix for suffix in contents} | {receipt}:
                raise ValueError("First-boot output namespace changed")
            for suffix, body in contents.items():
                item = custody._File(directory, image.name + suffix, max(1, len(body)))
                resources.append(item)
                if item.size != len(body) or item.sha != media.pin(body)["sha256"]:
                    raise ValueError("First-boot output changed after publication")
            custody._check_release_inputs(files, inputs, plan)
            outcome.update(accepted=True, all_release_files_and_receipt_synced=True,
                           directory_and_parent_fsync_completed=True, original_input_pins_rechecked=True)
            result["publication"] = outcome
            return result
    except BaseException as error:
        outcome.update(accepted=False, primary_error=repr(error), partial_output_preserved=outcome["output_created"])
        raise custody.CopyError("First-boot preparation failed: " + str(error), outcome) from error
