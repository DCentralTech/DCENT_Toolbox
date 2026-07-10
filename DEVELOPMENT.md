# Developing DCENT_Toolbox

This is the orientation guide for developers working on DCENT_Toolbox. Read
[`CONTRIBUTING.md`](CONTRIBUTING.md) first for the contribution workflow and the project's honesty
and safety rules; this document goes deeper on the package layout and the build.

## The big picture

DCENT_Toolbox is a Python CLI + TUI that **scans, detects, unlocks, audits, flashes, diagnoses, and
verifies** Bitcoin miners across multiple vendors and firmwares — entirely from the operator's
machine, with no cloud account, no dev fee, and no telemetry.

Two ideas run through the whole codebase:

1. **The proof-ladder.** Every action reports exactly what it proved and no more. A web upload is
   `accepted`, not `flashed`; a reachable device after an upload is `device_online_after_upload`, not
   `mining_proof_observed`; a timeout is `unknown`, never success. This honesty discipline is
   load-bearing and pinned by `tests/test_proof_vocabulary.py`. See
   [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) for the full vocabulary.
2. **Fail-closed safety.** Destructive actions require explicit `--yes`. Degraded or retired hardware
   is refused by the preflight. The on-demand BraiinsOS download is SHA-256 pinned and fails closed
   on mismatch.

## Package layout

```
src/dcent_toolbox/
  cli/            # argparse entrypoint, command modules, rich output (table/JSON/CSV)
  core/           # CLI-independent business logic: scanner, detector, installers, preflight
  backends/       # per-vendor backends: stock Antminer, BraiinsOS+, VNish, DCENT_OS, BitAxe, WhatsMiner
  transport/      # ssh (paramiko → node.js → sshpass fallback), http (httpx), cgminer RPC, web upload
  exploits/       # unlock/bypass/recon modules (signature bypass, SSH/API enablers, EEPROM, audit)
  diagnostics/    # SSH hardware probes + health reports
  preflight/      # pre-action validation, retired/degraded-hardware gates, support matrices
  locked_install/ # locked-stock recovery paths (Zynq CGI cascade, BB privesc, Amlogic OTG)
  tui/            # Textual keygen-aesthetic dashboard (`dcent tui`) + tool bridge
  audio/          # optional chiptune player for the TUI
  utils/          # network, target resolution, logging
tests/            # offline pytest suite (no network/hardware required)
packaging/        # PyInstaller one-file build helpers
desktop/          # Tauri GUI scaffold
```

The CLI entry point is `dcent = "dcent_toolbox.cli.app:main"` (see `pyproject.toml`).

## Building & running

```bash
# Python 3.9+
python -m venv .venv && . .venv/bin/activate     # .venv\Scripts\activate on Windows
pip install -e ".[dev]"                          # editable install + dev tools

dcent --help                                     # CLI
dcent doctor <miner-ip>                           # canonical read-only first step
dcent tui                                         # keygen-style dashboard (needs the [tui] extra)
```

Optional feature extras (combine freely): `[tui]` (Textual dashboard), `[audio]` (chiptune),
`[axe]`/`[esp]` (DCENT_axe USB-serial flash), `[amlogic]` (locked-Amlogic OTG host tool), `[grpc]`
(BraiinsOS gRPC), `[all]`. Until PyPI is published, install from a source checkout with
`pip install -e .` for the core scan/unlock/flash/diagnose mission and `pip install -e ".[all]"`
for every optional backend.

### Building a wheel

```bash
python -m build            # produces dist/*.whl + *.tar.gz
pip install dist/dcent_toolbox-*.whl     # installs into a clean venv with no source on path
```

The wheel is self-contained: the BraiinsOS S9 boot package is **not** bundled — the S9 install path
downloads it on demand from the upstream Braiins feed and verifies it against a SHA-256 pin (see
`core/braiins_installer.py`).

## Testing

```bash
pytest                       # full offline suite (no network, no hardware)
pytest tests/test_install_route_picker.py -q     # one module
ruff check src tests          # bug-class lint gate (F + E9)
```

The suite is offline by design. A handful of tests rely on reverse-engineering fixtures that only
exist in D-Central's private research tree; those **skip cleanly** in a standalone checkout — they do
not fail.

When you add a field to a shared dataclass, grep for **all** its test fixtures (including any behind
feature-gated paths) so you don't miss one the default collection skips.

## Coding standards

- **Python 3.9+**; argparse (not click); `rich` for output; `httpx` for async HTTP; `paramiko` core
  for SSH (with a node.js / sshpass fallback chain).
- **Honesty:** never report more than you proved — keep the proof-ladder vocabulary intact.
- **Safety:** destructive actions stay behind `--yes`; degraded/retired-hardware gates fail closed.
- **Attribution:** new source files carry `# SPDX-License-Identifier: GPL-3.0-only` +
  `# Copyright (c) D-Central Technologies — https://d-central.tech`.
- **No hardcoded credentials;** validate inputs at boundaries.

## Where to go deeper

- [`CAPABILITIES.md`](CAPABILITIES.md) — the full feature/capability reference.
- [`docs/PLATFORMS.md`](docs/PLATFORMS.md) — supported miners, firmwares, and control boards.
- [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) — CLI flags, environment variables, proof-ladder.
- [`docs/COMPARISON.md`](docs/COMPARISON.md) — how DCENT_Toolbox compares to other tools.

---

*Built by the Mining Hackers at [D-Central Technologies](https://d-central.tech/).*
