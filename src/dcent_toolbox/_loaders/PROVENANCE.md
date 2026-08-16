# Bundled K230 SPI-NAND stage loader — provenance

`loader_spi_nand.bin` (427,000 bytes) is Canaan's official prebuilt SPI-NAND
stage loader, extracted from the MIT-licensed `k230_flash` PyPI package
v1.3.0 (`k230_flash/loaders/loader_spi_nand.bin`), Copyright (c) 2025 Canaan
INC. MIT license: redistribution permitted with the notice retained (see the
k230_flash package LICENSE).

- sha256: `685215d34c1567e39f919b8dfd462e276c167061293bbce74fcfd62d28bb9c1f`
- Loaded to SRAM `0x80360000` in 1000-byte pages, then PROG_START (BROM path).

## Provenance note (2026-08-14)

Third-party re-hosts of this loader circulate on the web; at least one
differs from the official release (an older, smaller build). D-Central ships
ONLY the official Canaan package artifact, hashed above — do not substitute a
re-hosted copy without re-hashing it against the `k230_flash` release.
