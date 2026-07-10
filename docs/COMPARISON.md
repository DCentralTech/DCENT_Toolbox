# How DCENT_Toolbox Compares

There are several good tools for working with Bitcoin miners. They mostly solve **management** —
monitoring, configuration, and fleet operations. DCENT_Toolbox overlaps with that, but its center of
gravity is different: it's an **operator and repair-tech** tool for the messy real-world cases —
unlocking a locked unit you own, auditing closed-source firmware, recovering a board, and flashing
alternative firmware — across multiple vendors, entirely offline, with zero fees.

This page is an honest comparison, not a takedown. The other tools are good at what they do; we'll
say where they're the better choice.

## At a glance

| | **DCENT_Toolbox** | **pyasic** | **asic-rs** | **Braiins Toolbox** | **Luxor / LuxOS tools** |
| --- | --- | --- | --- | --- | --- |
| Type | Operator CLI + TUI | Python library | Rust library | Vendor management app | Vendor firmware + tooling |
| License | GPL-3.0 (open) | Open source | Open source (Apache-2.0) | Proprietary | Mostly proprietary |
| Dev fee | **0%** | none (it's a library) | none (it's a library) | firmware fee on Braiins OS+ | firmware fee on LuxOS |
| Distribution | source checkout now; PyPI / packaged binary planned | `pip install` | crate / Python bindings | vendor download | vendor |
| Vendor coverage | Bitmain, WhatsMiner, Avalon, BitAxe (+ generic) | broad multi-vendor | broad multi-vendor | Braiins-focused | Luxor/LuxOS-focused |
| Firmware **detection** | stock / BraiinsOS+ / LuxOS / VNish / DCENT_OS | broad | broad | own + some | own |
| **Unlock / SSH-enable** locked stock | **✅ (multi-generation)** | — | — | — | — |
| **EEPROM / recovery** tooling | **✅** | — | — | partial | partial |
| **Audit & clean** closed-source firmware | **✅** | — | — | — | — |
| **Install alternative firmware** | **✅ (multi-vendor, planned + gated)** | — | — | own firmware only | own firmware only |
| Offline / local-first | **✅ (no cloud, no account)** | ✅ (library) | ✅ (library) | varies | varies |
| Built-in TUI / GUI | **✅ (keygen-style TUI)** | — | — | ✅ | partial |
| Fleet / monitoring | ✅ (`serve` + Prometheus) | ✅ (as a library) | ✅ (as a library) | ✅ | ✅ |

(Where a competitor's exact behavior varies by version or isn't publicly fixed, we leave it general
rather than assert specifics.)

## Where DCENT_Toolbox is genuinely different

- **It unlocks and recovers, not just manages.** The other tools assume you already have access to
  the miner. DCENT_Toolbox's reason to exist is the case where you *don't* — a locked stock unit you
  own, a board with corrupted firmware, or a unit running closed firmware you want to inspect and
  replace. That includes a multi-generation SSH-enable cascade, EEPROM decrypt, NAND backup/restore,
  and per-vendor revert-to-stock.
- **It audits closed-source firmware for hidden behavior.** `dcent audit` / `dcent clean` find and
  remove hidden backdoors, phone-home telemetry, and silent dev-fee redirection from certain
  closed-source third-party firmware — on hardware you own. No other tool here does this.
- **It's multi-vendor in one place.** Bitmain, WhatsMiner, Avalon, and BitAxe from a single CLI,
  without switching apps — plus a read-only generic fallback so unknown gear is never mis-driven.
- **It's fee-free and offline by construction.** 0% dev fee, no cloud account, no license server, no
  telemetry. Everything runs from your machine.
- **It's honest about what it proved.** The proof-ladder vocabulary means a command never claims more
  than it demonstrated — an upload is "accepted", not "flashed"; a timeout is "unknown", not success.

## When to use the others

- **pyasic** — a mature, widely-used Python library for *programmatic* miner management across many
  vendors. If you're building your own monitoring/automation in Python, it's an excellent foundation.
  (The ecosystem is increasingly moving toward asic-rs; pyasic itself integrates well as a library,
  whereas DCENT_Toolbox is an end-user tool.)
- **asic-rs** — the Rust device-abstraction library many tools (including parts of DCENT_Toolbox) lean
  on for broad device support. Reach for it when you want a fast, typed library, not a CLI.
- **Braiins Toolbox** — the right call if you run a Braiins OS+ fleet and want first-party, supported
  management and OTA for Braiins firmware.
- **Luxor / LuxOS tooling** — the right call for LuxOS fleets that want vendor-supported management of
  LuxOS-specific features.

DCENT_Toolbox is complementary to all of these: use it for the unlock/audit/recover/flash work the
others don't cover, and use them where their fleet-management or library strengths fit your workflow.

---

See [PLATFORMS.md](PLATFORMS.md) for exactly which miners and boards are supported, the
[FAQ](FAQ.md) for common questions, and [CAPABILITIES.md](../CAPABILITIES.md) for the full feature
reference.
