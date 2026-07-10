# Contributing to DCENT_Toolbox

Thanks for your interest in DCENT_Toolbox! This tool reaches into real miners — it changes configs,
enables SSH, decrypts EEPROMs, and flashes firmware — so we hold contributions to a high bar,
especially anything that touches install, unlock, or flash paths. This guide explains how to
contribute effectively.

> **First, read [`GOVERNANCE.md`](GOVERNANCE.md).** DCENT_Toolbox's direction is set solely by
> D-Central Technologies; we decide what merges upstream and reserve the right to accept or decline
> any contribution. The GPL guarantees your freedom to fork — if our direction isn't yours, that's a
> welcome and supported path.

## Ways to help

- **Bug reports** — open a GitHub Issue using the bug template. Logs from real hardware are gold.
- **New platform / firmware support** — got a miner we don't detect or drive well? Your captures,
  fingerprints, and findings are extremely valuable. Use the platform-support issue template.
- **Documentation** — clarity fixes, command-reference improvements, and FAQ additions are always
  welcome.
- **Code** — bug fixes and features that advance the project's
  [values](GOVERNANCE.md#what-we-optimize-for-the-projects-values).

## Before you open a pull request

1. **Open an issue first** for anything non-trivial, so we can confirm it's a fit before you invest
   time. We'd hate for you to build something we then have to decline.
2. **Keep changes focused.** One logical change per PR. Small, reviewable diffs merge faster.
3. **Never weaken honesty (the proof-ladder).** The tool's outputs use a deliberate vocabulary —
   `dry_run_ready`, `confirmation_required`, `upload_accepted`, `device_online_after_upload`,
   `expected_version_observed`, `rollback_committed`, `mining_proof_observed`. A timeout is `unknown`,
   not success. An upload is `accepted`, not `flashed`. Do not let a command claim more than it
   proved. See [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) and `tests/test_proof_vocabulary.py`.
4. **Never weaken a safety gate.** Destructive actions stay behind `--yes`; degraded-hardware
   refusals, retired-unit blocks, and SHA-pinned download verification fail **closed**. If your
   change touches `install`, `flash`, `unlock`, `eeprom`, or the preflight, say so explicitly in the
   PR — it gets an extra review pass.
5. **Bring evidence for behavior changes.** A change to how the tool drives hardware should include a
   reproducible result where you can. "It runs" is not proof it does the right thing on a miner.
6. **Respect responsible use.** Don't add features whose only purpose is to attack hardware the
   operator doesn't own. See [`SECURITY.md`](SECURITY.md).

## Development setup

> See [`DEVELOPMENT.md`](DEVELOPMENT.md) for a deeper orientation (package layout, the backends,
> and the proof-ladder model).

```bash
# Python 3.9+
python -m venv .venv && . .venv/bin/activate     # or .venv\Scripts\activate on Windows
pip install -e ".[dev]"                          # editable install + test/lint deps

pytest                                            # full offline test suite
ruff check src tests                              # bug-class lint gate
dcent --help                                      # smoke test the CLI
```

Coding standards:

- **Python 3.9+**, standard library + `rich` (UI) + `httpx` (async HTTP) + `paramiko` (SSH) as core
  deps. Heavy/optional stacks (TUI, audio, esptool, gRPC) live behind extras — keep them optional.
- **argparse**, not click, for the CLI (consistency with the existing surface).
- **Comments** are written for an outside contributor: explain *why*, not just *what*.
- **Attribution:** new source files carry the header
  `# SPDX-License-Identifier: GPL-3.0-only` + `# Copyright (c) D-Central Technologies — https://d-central.tech`.
- **No hardcoded credentials**; validate inputs at boundaries; print results to stdout, errors to
  stderr.

## Sign-off (DCO)

By submitting a pull request, you certify the
[Developer Certificate of Origin](https://developercertificate.org/) — i.e. you wrote the code (or
have the right to submit it) and agree to license it under GPL-3.0. Add a `Signed-off-by:` line to
your commits (`git commit -s`). You retain copyright to your contribution; it is licensed to the
project under GPL-3.0.

## Review

Maintainers review for correctness, honesty, safety, and fit with the project's direction.
Install/unlock/flash changes go through an extra review pass. We may ask for changes, or we may
decline a PR that doesn't fit DCENT_Toolbox's direction — see [`GOVERNANCE.md`](GOVERNANCE.md).

## Security

Found a flaw in the tool itself (a destructive action that skips its confirmation, a credential leak,
a proof-ladder violation)? **Do not open a public issue.** Follow [`SECURITY.md`](SECURITY.md) and
email **security@d-central.tech**.

---

*Thanks for helping miners own and repair their own hardware the open way.*
— The Mining Hackers at [D-Central Technologies](https://d-central.tech/)
