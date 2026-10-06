"""Valid current-data substitutions must not replace the observed update data."""
import hashlib
import json
import os
from pathlib import Path

import pytest

from dcent_toolbox.core import native_sd_journey as journey

ROOT = Path(os.environ.get("DCENT_NATIVE_SD_TEST_ROOT", Path(__file__).resolve().parents[3]))


@pytest.mark.parametrize("target", tuple(journey.LEGACY_MODELS.values()))
def test_fully_rebound_valid_update_data_refuses(target, tmp_path):
    receipt = ROOT / "internal development notes"
    if not receipt.exists():
        pytest.skip("retained reviewed four-target populated image fixtures unavailable")
    fixtures = json.loads(receipt.read_bytes())
    assert fixtures["status"] == "PASS"
    held = next(row for row in fixtures["cases"] if row["target"] == target)
    plan = journey.plan_native_sd(board_target=target, action="update", image=ROOT / held["candidate"]["path"],
                                 current_image=ROOT / held["current"]["path"], output=tmp_path / "output")
    accepted = []

    def mutate(seam):
        if seam != "output_verified":
            return
        image = tmp_path / "output/dcentos-sd.img"
        raw = bytearray(image.read_bytes())
        payload = f"retained user data for {target}\n".encode()
        offset = raw.find(payload, 395264 * 512)
        assert offset > 395264 * 512 and raw.find(payload, offset + len(payload)) == -1
        raw[offset] = ord("R")  # actual file-content change; ext4 structure is untouched
        image.write_bytes(raw)
        whole, data = hashlib.sha256(raw).hexdigest(), hashlib.sha256(raw[395264 * 512:]).hexdigest()
        manifest = Path(str(image) + ".manifest.json")
        metadata = json.loads(manifest.read_bytes())
        metadata["image_sha256"] = whole
        metadata["artifacts"]["data.ext4"]["sha256"] = data
        manifest.write_bytes((json.dumps(metadata, indent=2) + "\n").encode())
        preparation = tmp_path / "output/toolbox-preparation.json"
        report = json.loads(preparation.read_bytes())
        report["output_image_sha256"] = whole
        preparation.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        validate, _ = journey._reader(target)
        observed = validate(image, target, current_snapshot=True)
        assert observed["qualified_full_candidate"] and observed["partition_sha256"][2] == data
        assert data != plan["inspection"]["current_image"]["partition_sha256"][2]
        accepted.append(True)

    with pytest.raises(ValueError, match="Prepared boot/root/data bytes differ"):
        journey.execute_native_sd(plan, fault=mutate)
    assert accepted == [True]
