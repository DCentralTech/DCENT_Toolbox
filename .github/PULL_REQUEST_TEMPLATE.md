<!--
Thanks for contributing to DCENT_Toolbox! Please read CONTRIBUTING.md and GOVERNANCE.md first.
D-Central sets the project's direction and decides what merges upstream — opening an issue
before a non-trivial PR saves everyone time.
-->

## What this changes
<!-- A clear summary. Link the issue it addresses: "Closes #123". -->

## Why
<!-- The problem it solves and which project value it advances (honesty / safety / openness /
     home-miner & repair UX / decentralization). -->

## Risk surface
- [ ] This PR does **not** touch `install`, `flash`, `unlock`, `eeprom`, or the preflight.
- [ ] This PR **does** touch an install/unlock/flash path (it will get an extra review pass).

## Honesty & safety
- [ ] No proof-ladder claim is strengthened beyond what the code proves (timeout ≠ success,
      upload ≠ flashed, online ≠ mining).
- [ ] No destructive action bypasses `--yes`; no fail-closed safety gate is weakened.

## Evidence
<!-- For behavior changes, attach reproducible results. "It runs" is not proof it does the right
     thing on a miner. -->
- Tests: <!-- pytest output -->
- Real-hardware result (if applicable):

## Checklist
- [ ] `pytest` passes; `ruff check src tests` clean
- [ ] New source files carry the SPDX + D-Central copyright header
- [ ] Commits are `Signed-off-by:` (DCO — see CONTRIBUTING.md)
- [ ] Used only for hardware I own or am authorized to test (responsible use — see SECURITY.md)
