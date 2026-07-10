---
name: Platform / firmware support
about: A miner or firmware DCENT_Toolbox doesn't detect or drive well
title: "[platform] "
labels: platform-support
---

> The most valuable thing you can attach here is **real output** — fingerprints, detector results,
> and logs from the actual hardware. That's how new platform support gets built.

## The miner
- Model: <!-- e.g. Antminer S19j Pro, WhatsMiner M30S, Avalon 1246 -->
- Firmware: <!-- stock / BraiinsOS+ / LuxOS / VNish / other -->
- Control board / SoC (if known): <!-- e.g. Zynq, Amlogic A113D, BeagleBone, CV1835 -->

## What the tool does today
<!-- e.g. `dcent detect` mis-identifies it; `dcent fingerprint` returns unknown; a route is missing -->

## Captures (the gold)
<!-- Paste in code blocks. Redact anything you don't want public. -->

```
# dcent detect <ip> --format json
# dcent fingerprint <ip>
# any relevant SSH / API output
```

## What you'd like to be able to do
<!-- e.g. detect, info, pools, install, audit -->
