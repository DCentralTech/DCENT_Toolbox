# SPDX-License-Identifier: GPL-3.0-only
"""A15x file-media staging model using the partitions from each verified package DTB."""
import hashlib
import json
from dataclasses import replace
from pathlib import Path
import tempfile

import pytest

from dcent_toolbox.core.k230_aup import K230AupError, parse_k230_aup
from dcent_toolbox.core.k230_aup_layout import verify_aup_linux_layout


ROOT = Path(__file__).resolve().parents[3]
STOCK = ROOT / "research/firmware-archive/avalon-k230/stock"
FILES = {"air": "Avalon_15x_release_OTA_2025081201_131780c.aup",
         "hydro": "Avalon_15xHY_release_OTA_2025111202_773bb92.aup"}
ERASED = b"\xff" * (1 << 20)


def digest_region(media, offset, size):
    media.seek(offset)
    digest = hashlib.sha256()
    while size:
        chunk = media.read(min(size, 1 << 20))
        assert chunk, "unexpected end of file NAND"
        digest.update(chunk)
        size -= len(chunk)
    return digest.hexdigest()


@pytest.mark.parametrize("variant", FILES)
@pytest.mark.parametrize("active", ["a", "b"])
def test_inactive_staging(variant, active, tmp_path):
    raw = (STOCK / FILES[variant]).read_bytes()
    package = parse_k230_aup(raw)
    layout = verify_aup_linux_layout(raw, package)
    assert layout["matched_aup_windows"] == 12
    wrong_tag = "KM1v1_X4_HY" if variant == "air" else "KM1v2_X3_AC_LT"
    with pytest.raises(K230AupError, match="held 15x"):
        verify_aup_linux_layout(raw, replace(package, hardware_tag=wrong_tag))
    inactive = "b" if active == "a" else "a"
    partitions = {p["label"]: (int(p["nand_offset"], 16), p["nand_size"])
                  for p in layout["partitions"] if p["label"] != "all_flash"}
    protected = [name for name in partitions if name.endswith("_" + active)
                 or name.startswith("uboot_spl_") or name == "data"]
    assert len(protected) == 9
    selector = tmp_path / "modeled-selector"
    rows = []
    cuts = [(item.name, fault) for item in package.items for fault in ("partial", "bad-readback")]
    for target, fault in [*cuts, (None, "complete")]:
        with tempfile.TemporaryFile() as media:
            media.truncate(layout["nand_bytes"])
            for name, (offset, size) in partitions.items():
                media.seek(offset)
                media.write(hashlib.sha256(name.encode()).digest())
                media.seek(offset + size - 1)
                media.write(b"\x33")
            previous = {name: digest_region(media, *partitions[name]) for name in protected}
            selector.write_text(active)
            verified = []
            env_before = digest_region(media, *partitions["uboot_env_" + inactive])
            for item in package.items:
                offset, size = partitions[item.name + "_" + inactive]
                payload = item.payload(raw)
                media.seek(offset)
                for i in range(0, size, len(ERASED)):
                    media.write(ERASED[:min(size - i, len(ERASED))])
                media.seek(offset)
                if item.name == target and fault == "partial":
                    media.write(payload[:len(payload) // 2])
                    break
                media.write(payload)
                if item.name == target:
                    media.seek(offset + len(payload) - 1)
                    media.write(bytes([payload[-1] ^ 1]))
                actual = digest_region(media, offset, len(payload))
                if actual != hashlib.sha256(payload).hexdigest():
                    assert item.name == target and fault == "bad-readback"
                    break
                verified.append(item.name)
            else:
                selector.write_text(inactive)
            assert all(digest_region(media, *partitions[name]) == digest for name, digest in previous.items())
            assert selector.read_text() == (inactive if target is None else active)
            expected = [item.name for item in package.items]
            assert verified == (expected if target is None else expected[:expected.index(target)])
            env_after = digest_region(media, *partitions["uboot_env_" + inactive])
            env_touched = target is None or expected.index(target) >= expected.index("uboot_env")
            assert (env_before != env_after) == env_touched
            rows.append({"component": target, "fault": fault, "readback_verified": verified,
                         "protected_regions": previous, "inactive_environment_changed": env_touched,
                         "inactive_environment_sha256": env_after, "model_selected": selector.read_text()})
    out = ROOT / ".b8/05"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{variant}-{active}.json").write_text(json.dumps({
        "package": hashlib.sha256(raw).hexdigest(), "hardware_tag": package.hardware_tag,
        "software_tag": package.software_tag, "dtb": layout["dtb_sha256"], "cases": rows,
        "scope": "ordinary-file inactive staging; model selector external to NAND; boot selection unverified"
    }, indent=2) + "\n")
