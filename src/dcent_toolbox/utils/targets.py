# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Target resolution — CSV, CIDR, range, and scan-based targeting."""

from __future__ import annotations

import csv
from pathlib import Path

from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.utils.network import parse_network


def resolve_targets(targets: list[str]) -> list[Miner]:
    """Resolve target specifications into a list of Miner objects.

    Supports:
        - Single IP: "192.168.1.100"
        - CIDR: "192.168.1.0/24"
        - Range: "192.168.1.100-120"
        - CSV file: "miners.csv" (must have 'ip' column)
        - Mixed: multiple of the above
    """
    miners: list[Miner] = []
    seen_ips: set[str] = set()

    for target in targets:
        target = target.strip()
        if not target:
            continue

        # CSV file
        if target.endswith(".csv") and Path(target).exists():
            for miner in _load_csv(target):
                if miner.ip not in seen_ips:
                    seen_ips.add(miner.ip)
                    miners.append(miner)
        else:
            # Network spec (single IP, CIDR, or range)
            for ip in parse_network(target):
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    miners.append(Miner(ip=ip))

    return miners


def _load_csv(path: str) -> list[Miner]:
    """Load miners from a CSV file. Expects at least an 'ip' column."""
    miners: list[Miner] = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "ip" not in reader.fieldnames:
            raise ValueError(
                f"CSV file {path!r} is missing required 'ip' column "
                f"(found columns: {list(reader.fieldnames or [])})"
            )
        for row in reader:
            ip = row.get("ip", "").strip()
            if not ip:
                continue
            miner = Miner(ip=ip)
            if "password" in row and row["password"]:
                miner.credentials = ("root", row["password"].strip())
            if "model" in row and row["model"]:
                miner.model = row["model"].strip()
            if "mac" in row and row["mac"]:
                miner.mac = row["mac"].strip().lower()
            if "firmware" in row and row["firmware"]:
                try:
                    miner.firmware = FirmwareType(row["firmware"].strip().lower())
                except ValueError:
                    pass
            miners.append(miner)
    return miners


def export_csv(miners: list[Miner], path: str) -> None:
    """Export miners to a CSV file."""
    fieldnames = [
        "ip", "make", "model", "firmware", "firmware_version",
        "hostname", "mac",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for m in miners:
            writer.writerow({
                "ip": m.ip,
                "make": m.make.value,
                "model": m.model,
                "firmware": m.firmware.value,
                "firmware_version": m.firmware_version,
                "hostname": m.hostname,
                "mac": m.mac,
            })
