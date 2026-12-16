# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""build-flash command — full dev loop: build → flash → reset → monitor."""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "build-flash",
        help="Dev loop: find firmware → flash → reset → serial monitor",
    )
    p.add_argument("port", help="Serial port (e.g., COM3, /dev/ttyUSB0)")
    p.add_argument(
        "--build-dir", "-d", default=".",
        help="Path to build directory containing firmware .bin (default: current dir)",
    )
    p.add_argument(
        "--baud", type=int, default=115200,
        help="Serial monitor baud rate (default: 115200)",
    )
    p.add_argument(
        "--flash-baud", type=int, default=460800,
        help="Flash baud rate for esptool (default: 460800)",
    )
    p.add_argument(
        "--no-monitor", action="store_true",
        help="Skip opening serial monitor after flash",
    )
    p.add_argument(
        "--firmware", "-f", default=None,
        help="Explicit firmware .bin path (skip auto-detection)",
    )
    p.add_argument(
        "--erase", action="store_true",
        help="Erase entire flash before writing",
    )
    p.add_argument(
        "--accept-unsigned-esp-lab-only",
        action="store_true",
        help=(
            "Lab-only: flash an ESP image that has NO verified companion signed "
            "DCENT_axe manifest (e.g. a raw/stock AxeOS bin). Fail-closed by "
            "default; this prints a loud unsigned/unverified warning and is for "
            "a bench unit you control."
        ),
    )
    p.add_argument(
        "--accept-elf-dev",
        action="store_true",
        help=(
            "Lab-only: USB-flash an unsigned developer ESP ELF (cargo build "
            "artifact). ELF images are not signature-validated; this prints a "
            "loud unverified-developer-image warning."
        ),
    )
    from dcent_toolbox.core.esp_rail_risk import add_ds4432u_argument
    add_ds4432u_argument(p)
    p.set_defaults(func=run)


def _gate_esp_flash(
    console: Console,
    firmware_path: Path,
    *,
    accept_unsigned: bool,
    accept_elf_dev: bool,
    yes: bool,
    device: str = "", accept_ds4432u_risk=(), payload_digest=None,
) -> bool:
    """Fail-closed ESP signed-manifest / ELF gate for the build-flash dev loop.

    Mirrors the ``dcent flash --serial`` USB path exactly: any classified ESP
    application image requires a discoverable + Ed25519-verified companion signed
    DCENT_axe manifest. This REUSES the shared helpers in :mod:`flash` (the same
    content-triggered :func:`firmware_validator.validate_dcentaxe_esp_flash` core
    plus the one non-suppressible ``_emit_esp_override_warning`` helper) so
    build-flash cannot remain the surviving FAIL-OPEN path. Returns ``True`` to
    proceed, ``False`` if refused/cancelled (a message is already printed).
    """
    from dcent_toolbox.cli.commands.flash import (
        _emit_esp_override_warning,
        _inspect_firmware_local,
        _validate_usb_serial_dcentaxe_manifest,
    )

    inspection = _inspect_firmware_local(firmware_path)
    if not inspection.is_esp32_serial_image:
        console.print(
            f"[red]Refusing flash: {inspection.detail} "
            "Use an ESP32 ELF or ESP32 .bin image for USB serial flashing.[/red]"
        )
        return False

    # ELF images skip ALL signature validation (raw cargo build artifacts with no
    # companion manifest) — gate behind --accept-elf-dev, mirroring flash.py.
    elf_override_used = False
    if inspection.kind == "esp32_elf":
        if not accept_elf_dev:
            console.print(
                "[red]Refusing to flash an unverified developer ESP ELF image: "
                "ESP ELF artifacts are NOT signature-validated. Re-run with "
                "--accept-elf-dev to flash a developer ELF on a bench unit you "
                "control, or use a signed factory .bin + companion manifest.[/red]"
            )
            return False
        elf_override_used = True

    manifest_ok, manifest_detail, lab_override_used = _validate_usb_serial_dcentaxe_manifest(
        firmware_path,
        inspection,
        accept_unsigned_esp_lab_only=accept_unsigned, device=device, payload_digest=payload_digest, accept_ds4432u_risk=accept_ds4432u_risk,
    )
    if not manifest_ok:
        console.print(f"[red]{manifest_detail}[/red]")
        return False

    # Loud, non-suppressible warning + confirm whenever a lab override (unsigned
    # bin OR developer ELF) is engaged. Reuses the SAME helper as flash.py; with
    # --yes the override flag itself is the acknowledgement.
    if lab_override_used or elf_override_used:
        warn_detail = (
            manifest_detail
            if lab_override_used
            else (
                "UNVERIFIED DEVELOPER ELF — LAB ONLY: flashing an unsigned ESP ELF "
                "artifact. Boot/app-valid/mining proof and signature provenance are "
                "NOT proven. Bench unit only."
            )
        )
        if not _emit_esp_override_warning(warn_detail, yes=yes, structured=False):
            console.print("[yellow]Cancelled[/yellow]")
            return False

    return True


def _find_firmware(build_dir: Path) -> Path | None:
    """Find the best firmware binary in a build directory.

    Prefers files with 'firmware' or 'merged' in the name.
    Falls back to the most recently modified .bin file.
    """
    bins = list(build_dir.rglob("*.bin"))
    if not bins:
        return None

    # Prefer files with priority keywords in name
    priority_keywords = ["firmware", "merged", "combined", "app", "ota"]
    for keyword in priority_keywords:
        matches = [b for b in bins if keyword in b.stem.lower()]
        if matches:
            # Return the most recently modified match
            return max(matches, key=lambda p: p.stat().st_mtime)

    # Fall back to most recently modified .bin
    return max(bins, key=lambda p: p.stat().st_mtime)


def run(args: argparse.Namespace) -> None:
    console = Console()
    port = args.port
    build_dir = Path(args.build_dir).resolve()
    yes = getattr(args, "yes", False)

    # Step 1: Find firmware binary
    console.print("\n[bold cyan]Step 1/4:[/bold cyan] Finding firmware binary...")

    if args.firmware:
        firmware_path = Path(args.firmware).resolve()
        if not firmware_path.exists():
            console.print(f"[red]Firmware file not found: {args.firmware}[/red]")
            return
    else:
        if not build_dir.exists():
            console.print(f"[red]Build directory not found: {build_dir}[/red]")
            return

        firmware_path = _find_firmware(build_dir)
        if firmware_path is None:
            console.print(f"[red]No .bin files found in {build_dir}[/red]")
            console.print("  Tip: Use --firmware to specify the binary, or --build-dir to point to your build output")
            return

    size_kb = firmware_path.stat().st_size / 1024
    console.print(f"  Found: [cyan]{firmware_path.name}[/cyan] ({size_kb:.1f} KB)")

    # Fail-closed ESP signed-manifest / ELF gate (mirrors `dcent flash --serial`).
    # build-flash was the surviving FAIL-OPEN path: it called esptool usb_flash()
    # after only a warn-only 0xE9-magic/size check, with NO signed-manifest gate,
    # NO ELF gate, and NO override. Route it through the SAME shared validator the
    # USB flash path uses so a renamed/raw/ELF ESP image cannot flash unless an
    # explicit override is passed.
    from dcent_toolbox.core.esp_rail_risk import image_digest
    expected_digest = image_digest(firmware_path)
    if not _gate_esp_flash(
        console,
        firmware_path,
        accept_unsigned=getattr(args, "accept_unsigned_esp_lab_only", False),
        accept_elf_dev=getattr(args, "accept_elf_dev", False),
        device=port, payload_digest=expected_digest, accept_ds4432u_risk=getattr(args, "accept_ds4432u_risk", ()),
        yes=yes,
    ):
        return

    # Validate firmware
    try:
        from dcent_toolbox.core.firmware_validator import validate_esp32_binary
        valid, msg = validate_esp32_binary(firmware_path)
        if valid:
            console.print(f"  [green]Validated: {msg}[/green]")
        else:
            console.print(f"  [yellow]Warning: {msg}[/yellow]")
            if not yes:
                confirm = input("  Flash anyway? [y/N] ")
                if confirm.lower() not in ("y", "yes"):
                    console.print("[yellow]Cancelled[/yellow]")
                    return
    except Exception:
        pass  # validator is best-effort

    # Confirm
    if not yes:
        erase_note = " (erase first)" if args.erase else ""
        console.print(f"\n[bold yellow]Flash {firmware_path.name} → {port}{erase_note}[/bold yellow]")
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    # Step 2: Flash firmware
    console.print("\n[bold cyan]Step 2/4:[/bold cyan] Flashing firmware...")

    try:
        from dcent_toolbox.transport.esptool_flash import usb_flash
    except ImportError:
        console.print("[red]esptool not installed. Run: pip install esptool pyserial[/red]")
        return

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:
        task = progress.add_task("Flashing...", total=100)

        def on_progress(pct: int, msg: str):
            progress.update(task, completed=pct, description=msg)

        success, result_msg = asyncio.run(usb_flash(
            port, str(firmware_path),
            expected_digest=expected_digest,
            accept_ds4432u_risk=tuple(getattr(args, "accept_ds4432u_risk", ())),
            accept_unsigned_esp_lab_only=getattr(args, "accept_unsigned_esp_lab_only", False),
            accept_elf_dev=getattr(args, "accept_elf_dev", False),
            baud=args.flash_baud,
            erase_first=args.erase,
            on_progress=on_progress,
        ))

    if not success:
        console.print(f"\n[red bold]Flash failed:[/red bold] {result_msg}")
        return

    console.print(f"  [green]{result_msg}[/green]")

    # Step 3: Reset device
    console.print("\n[bold cyan]Step 3/4:[/bold cyan] Resetting device...")

    try:
        import serial  # type: ignore
        with serial.Serial(port, args.baud) as ser:
            ser.dtr = False
            ser.rts = True
            time.sleep(0.1)
            ser.rts = False
            ser.dtr = False
            time.sleep(0.1)
        console.print("  [green]Device reset[/green]")
    except ImportError:
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "esptool", "--port", port, "run"],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            console.print("  [green]Device reset (esptool run)[/green]")
        else:
            console.print(f"  [yellow]Reset may have failed: {result.stderr[-200:]}[/yellow]")
    except Exception as e:
        console.print(f"  [yellow]Reset failed: {e}[/yellow]")

    # Step 4: Serial monitor
    if args.no_monitor:
        console.print("\n[bold cyan]Step 4/4:[/bold cyan] Monitor skipped (--no-monitor)")
        console.print("\n[bold green]Done![/bold green]")
        return

    console.print(f"\n[bold cyan]Step 4/4:[/bold cyan] Opening serial monitor on {port} @ {args.baud} baud...")
    console.print("  [dim]Press Ctrl+C to exit[/dim]\n")

    # Small delay for device to start booting
    time.sleep(0.5)

    _serial_monitor(console, port, args.baud)


def _serial_monitor(console: Console, port: str, baud: int) -> None:
    """Simple serial monitor — reads and prints lines until Ctrl+C."""
    try:
        import serial  # type: ignore
    except ImportError:
        console.print("[red]pyserial not installed. Run: pip install pyserial[/red]")
        return

    try:
        with serial.Serial(port, baud, timeout=1) as ser:
            while True:
                try:
                    line = ser.readline()
                    if line:
                        text = line.decode(errors="replace").rstrip()
                        # Color-code common log levels
                        if "ERROR" in text or "PANIC" in text:
                            console.print(f"[red]{text}[/red]")
                        elif "WARN" in text:
                            console.print(f"[yellow]{text}[/yellow]")
                        elif "INFO" in text:
                            console.print(text)
                        else:
                            console.print(f"[dim]{text}[/dim]")
                except KeyboardInterrupt:
                    raise
                except Exception:
                    # Transient read errors — keep going
                    pass
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitor stopped[/yellow]")
    except serial.SerialException as e:
        console.print(f"[red]Serial error: {e}[/red]")
        console.print("  Tip: Make sure no other program is using the port")
    except Exception as e:
        console.print(f"[red]Monitor error: {e}[/red]")
