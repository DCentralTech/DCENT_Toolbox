# SPDX-License-Identifier: GPL-3.0-only
"""Create-only regular-file preparation and data-preserving native SD updates."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from .native_sd_image import _open_regular, _regular, _unique
from .zynq_native_sd_card import _snapshot, validate_zynq_native_card


def prepare_zynq_native_media(path: Path, target: str, *, output: Path | None = None,
                              operation="prepare", current_image: Path | None = None) -> dict:
    if operation not in ("prepare", "update", "recovery"):
        raise ValueError("choose prepare, update or recovery")
    if (operation == "update") != (current_image is not None):
        raise ValueError("an exact current offline image is required only for update")
    candidate = validate_zynq_native_card(path, target)
    current = (validate_zynq_native_card(current_image, target, current_snapshot=True)
               if current_image is not None else None)
    if current and current["data_uuid"] != candidate["data_uuid"]:
        raise ValueError("exact data UUID required; implicit data migration refused")
    result = {**candidate, "operation": operation, "current_image": current,
              "current_image_preserved": current is not None, "output_directory": None,
              "update_scope": "new image with exact prior data partition" if current else "fresh SD image with empty data partition"}
    if output is None:
        return result
    output = Path(output).absolute()
    if output.exists() or output.is_symlink() or output.parent.resolve() != output.parent:
        raise ValueError("new direct output directory required; preserve existing output")
    source = Path(candidate["image_path"])
    metadata = _snapshot(Path(candidate["manifest_path"]), 1024*1024)
    if hashlib.sha256(metadata).hexdigest() != candidate["manifest_sha256"]:
        raise ValueError("candidate manifest changed before preparation")
    output.mkdir(mode=0o700)
    image = output / source.name
    result_path = output / "toolbox-preparation.json"
    try:
        with _open_regular(source, _regular(source, candidate["image_bytes"])) as incoming, image.open("xb") as outgoing:
            image.chmod(0o600)
            digest, count = hashlib.sha256(), 0
            for chunk in iter(lambda: incoming.read(1024*1024), b""):
                count += len(chunk)
                if count > candidate["image_bytes"]:
                    raise ValueError("candidate grew during preparation")
                outgoing.write(chunk)
                digest.update(chunk)
            outgoing.flush()
            os.fsync(outgoing.fileno())
        if count != candidate["image_bytes"] or digest.hexdigest() != candidate["image_sha256"]:
            raise ValueError("candidate changed during preparation")
        if current:
            prior = Path(current["image_path"])
            with _open_regular(prior, _regular(prior, current["image_bytes"])) as incoming, image.open("r+b") as outgoing:
                full_digest, data_digest, count = hashlib.sha256(), hashlib.sha256(), 0
                outgoing.seek(candidate["data_offset"])
                for chunk in iter(lambda: incoming.read(1024*1024), b""):
                    if count+len(chunk) > current["image_bytes"]:
                        raise ValueError("current snapshot grew during preparation")
                    full_digest.update(chunk)
                    if count+len(chunk) > current["data_offset"]:
                        part = chunk[max(0,current["data_offset"]-count):]
                        outgoing.write(part)
                        data_digest.update(part)
                    count += len(chunk)
                outgoing.flush()
                os.fsync(outgoing.fileno())
            if count != current["image_bytes"] or full_digest.hexdigest() != current["image_sha256"] or data_digest.hexdigest() != current["partition_sha256"][-1]:
                raise ValueError("current snapshot changed during data preservation")
            record = json.loads(metadata, object_pairs_hook=_unique)
            record["artifacts"]["data.ext4"] = {"bytes": 64*1024*1024, "sha256": data_digest.hexdigest()}
            record["partitions"][-1] = dict(record["artifacts"]["data.ext4"])
            record["image_sha256"] = hashlib.sha256(_snapshot(image, candidate["image_bytes"])).hexdigest()
            record["sd_update"] = {"template_manifest_sha256": candidate["manifest_sha256"],
                                    "current_snapshot_sha256": current["image_sha256"],
                                    "data_preserved_byte_exact": True}
            metadata = (json.dumps(record, indent=2)+"\n").encode()
        sidecar = Path(str(image)+".manifest.json")
        with sidecar.open("xb") as stream:
            stream.write(metadata)
            stream.flush()
            os.fsync(stream.fileno())
        checked = validate_zynq_native_card(image, target, current_snapshot=current is not None)
        if checked["manifest_sha256"] != hashlib.sha256(metadata).hexdigest() or checked["partition_sha256"][:-1] != candidate["partition_sha256"][:-1] or checked["partition_sha256"][-1] != (current or candidate)["partition_sha256"][-1]:
            raise ValueError("complete prepared card differs from selected input partitions")
        if validate_zynq_native_card(path,target) != candidate or (
            current and validate_zynq_native_card(current_image,target,current_snapshot=True) != current
        ):
            raise ValueError("input changed before preparation completed")
        result.update(state="new_sd_update_prepared" if current else "new_sd_candidate_prepared",
                      output_directory=str(output), output_image=str(image),
                      output_image_sha256=checked["image_sha256"], data_preserved_byte_exact=current is not None)
        with result_path.open("x",encoding="utf-8") as stream:
            json.dump(result,stream,indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if os.name == "posix":
            descriptor=os.open(output,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return result
    except BaseException as error:
        with (output/"toolbox-preparation-failed.json").open("x",encoding="utf-8") as stream:
            json.dump({"status":"FAIL","error":repr(error),"partial_output_preserved":True},stream,indent=2)
            stream.write("\n")
        raise
