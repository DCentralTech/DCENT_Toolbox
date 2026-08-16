# DCENT_Toolbox Gauntlet

Engineering memory for the Maximum Gauntlet Loop. Not a product claim.

**North Star:** Download → Launch → Discover → Identify → Prepare → Install DCENT_OS → Verify → Mine

A user should not have to know SSH, control-board families, or which signed artifact matches which SoC.

## Current weakest areas

1. **Vendor first-install is still not one-click.** S9 is the only public-beta network write path. S19/S19j Pro / S19k / S21 stock first-install remains evidence-gap or lab-gated. G17 names a plan-only readiness verdict. G6 plans a fetch but **no verified HTTPS URL is published**. Pin-hash is not Ed25519.
2. **Discovery is neighbour-first.** Fresh ARP/UDP first. Empty/stale ARP plans a cheap port-80 presence probe, then identifies only responders — not a 6-port CIDR identify. `--no-arp` still uses the local `/24`. MAC/model hints are not identity. G53 fills held-prefix `vendor_hint` on ARP rows and can replay `--from-arp`; it is not a full OUI database or Braiins-class scan speed.
3. **GUI is a scaffold.** Tauri desktop does not install. TUI is the flagship interactive surface. InstallWizard consumes shared capability/first_install/verify; Verify cannot claim proven on ambiguous or stock evidence-gap identity.
4. **Python runtime / source checkout.** One-file spec exists and is graded (`dcent package readiness`). No published Windows/macOS/Linux download URL. Launch still requires Python.
5. **Prepare/unlock is plan-only.** G19 ranks the rail. G20 builds the recommended archive in-process and reports sha256; nothing is uploaded. Ambiguous boards never get a generic unlock. No `--yes`. Still does not execute unlock on a miner. G51 now *selects* the Amlogic USB-OTG rail from `ssh:soc=amlogic` instead of leaving Prepare as observe/unknown.

## Active quality bars

| Component | Bar | Status |
|---|---|---|
| Identity / capability profile | Model name never silently selects a control board when more than one family fits. Live `detect` heuristics must not re-introduce the guess. | **G1/G16/G51/G52 MEET** — SSH `soc=amlogic` is a family; generic `zynq` is not AM2; held HTTP `3.14.0-xilinx`/`4.6.0-xilinx` split AM1/AM2 |
| Homer `--simple` | Same plan from `--board` or `--from-facts`. JSON adds `capability` + `prepare` + `artifact`. Table names the expected signed package. Next-action commands stay plan-only. | **G1/G4/G5 MEET after critic harden** |
| Discover | Default range is the operator's LAN; scan rows can emit the same fail-closed capability profile | **G2/G3/G7/G13/G53 MEET** — neighbour-first; ARP vendor_hint from held prefixes only; `--from-arp` replay; MAC is not identity |
| Artifact name | Unique `board_target` names expected filenames or says missing; S19k ≠ S21; no fetch | **G5/G47 MEET** — InstallWizard admits only named files; filename match ≠ signature proof |
| Artifact fetch | Plan-gated fetch of the *named* file; no invented URL; Homer 5–7 fail-closed until present+inspected | **G6/G18 MEET** — catalog + local pin file; inspect requires authority-v1; pin-hash ≠ Ed25519 |
| First-install transaction | Stock S19-class owner, no root, no local artifact → safe next action without expert flags | **G9/G11/G17/G21/G22/G23/G48/G49/G50 MEET** — wizard + Confirm execute use the write-block; palette/fleet bind selected-miner identity; S9 stays out |
| Packaging | One trustworthy artifact per OS/arch | **G10 started** — spec+hiddenimports+fund graded; no published URL; Python still required |
| Verify | Mining-proof cannot certify ambiguous identity or stock first-install evidence-gap; S19k ≠ S21 floor | **G12/G24–G46 MEET** — all miner-detail tabs plan-only; live fetch after Confirm |

## Outstanding competitor gaps

- Braiins Toolbox / BTCTools: faster LAN presence (ARP/UDP), MAC/OUI, one-pass fleet row.
- Luxor Commander: fleet telemetry density and bulk actions.
- Vendor installers: they install *their* firmware; we still require a local signed DCENT package and expert `--accept-*` flags on every current-gen Antminer except S9.

## Unresolved critic findings

Closed in the G1 harden (still not whole-product superiority):

- Live `detect --capabilities` no longer inherits `board_target=Antminer S19j Pro` / `board_family=amlogic` from `_sync_platform_basics`.
- Conflicting family+SoC no longer unique-picks a board.
- `ssh_available` is not treated as authenticated.
- `next_action.command` is `--plan` only.
- BHB56903 + S21 is refused. `--board am2-s19j` aliases to `am2-s19jpro-zynq`.

Closed later in this campaign (not a Red Team superiority demonstration):

- G3: `create_install_plan` consumes the profile when SSH is down (no `s19j` → amlogic guess).
- G2: `scan --capabilities` emits the profile; S19j Pro model-only stays ambiguous.
- G4: Prepare is plan-only on the same profile.
- G5: Artifact locator names expected files; model-only names none; S19k refuses S21 tars.

Still open:

- TUI InstallWizard consumes capability/first_install/verify. Fleet + map/matrix + leaderboard/bot/serve default to neighbour-first (G13–G15). Some operate-on-subnet help examples still show a CIDR.
- Generic `soc=zynq` is still `{am1,am2}`, not a unique family (correct; G51 drops the detector `zynq→am2` guess on the miner).
- G51 closed the G16 residual: `observations_from_miner` keeps hardware-justified SSH SoC family and copies `ssh:soc=*`.
- G52: stock HTTP `get_system_info.cgi` now version-splits held Xilinx kernels (`3.14.0-xilinx` → AM1, `4.6.0-xilinx`/`4.x.x-xilinx` → AM2). Generic `xilinx` stays non-unique. HTTP Amlogic/meson is still not a detector token (no held CGI kernel string).
- G2–G4 never had their own independent critic write-up (G1 and G5 did).
- Filename match is not Ed25519 / release-key proof.
- G10: no published one-file URL; `python_runtime_required` stays true; `versions.py` still GETs `api.github.com` for changelog notes (not a download ad).

## Next high-impact targets

1. Publish a real immutable HTTPS URL and pin it in `artifact_catalog` (do not invent one). Then a local-only download can be authorized separately from `--yes`.
2. Produce a maintainer-built signed one-file per OS/arch and pin its hash (still no invented download URL).
3. TUI InstallWizard on the shared profile + artifact object (no second identity ladder).
4. Independent critic of G2–G4 if those surfaces grow.
5. G58: live `.88` Track1 `/tmp` **accepted a solo.ckpool.org share** after `kill -9` bosminer+bos-tools (not S99 stop). Frame `55 AA 21 36`. FLASH NOT_YET. Toolbox customer path still mining-off / no signed S19k URL / Python launch / stock first-install evidence-gap. Not GOAL COMPLETE.
6. G59 (2026-08-15): **S21 OTA rail landed.** `dcent ota update-fleet` now executes S21-class Amlogic installs (`FLEET_OTA_INSTALL_METHODS` += `amlogic_rootfs_window`; honest `write_verified_readback` terminal state; `--accept-vnish-aml-rootfs-window` pass-through; DCENT_OS am3-s21* manifests advertise the OTA `update_command` behind `dcent_require_toolbox_update_contract`). Same session fixed the G21-G23 side effect that had `first_install_write_block` vetoing the guarded route for ANY S21-class unit (unstamped context resolved through the S19 lane's `_REFUSED_TARGETS`): new `guarded_amlogic_route` skip — stamped blockers + `customer_writable=false` still refuse. Remaining for customer-grade S21 OTA: unlock execution on a live unit (G5 weakest area #5), restore-verified backup + one witnessed write/reboot/verify on a bench S21, published signed URL. Tests: `test_ota_fleet_s21_rootfs_window.py` 18/18; net 421/0. Doc: `internal development notes`.
