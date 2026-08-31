# DCENT Nano 3 independent authority image

This directory builds the separately deployed x86-64 authority used by the
Canaan Avalon Nano 3 / Nano 3s / Avalon Q fixture. It is not miner firmware.
The image has a Secure-Boot-signed UKI, dm-verity root, separate writable
`/var`, and a deployment partition that is mounted read-only at runtime.

The generic image contains only empty package placeholders. A deployment
partition must provide:

- `package.ustar`, the canonical signed authority package;
- `credstore.encrypted/`, containing the five TPM/host-bound systemd encrypted
  credentials named by package v11.

Package v11 includes the only authority `.network` file. It binds a site-qualified
Ethernet MAC to the static controller address, disables DHCP, router
advertisements, link-local addressing, DNS discovery, forwarding, masquerading,
and default routing, and installs only the signed route to the isolated audit
subnet through its signed gateway. The materializer places this file before
`systemd-networkd` starts; the authority service requires networkd's wait-online
gate to succeed before it can start.

At boot, the privileged materializer independently verifies the external
32-byte Ed25519 trust pin, stages and verifies every package byte, read-only
bind-mounts the archive and payloads over the immutable placeholders, removes
the writable staging aliases, reloads systemd, and starts the package unit.
Partial activation is rolled back in reverse order. The YubiHSM and PTP daemons
then reverify the same package with unit-scoped trust-pin credentials before
using its signed hardware profile.

Production keys are never generated or stored here. The mkosi invocation must
supply a Secure Boot signing key/certificate and a distinct PCR signing
key/certificate. Development keys and every `mkosi.output*` directory are
non-production and must remain untracked. Secure Boot auto-enrollment is
deliberately disabled: production PK, KEK, and db custody and enrollment are a
separate two-witness ceremony, and the image-signing key must not silently
become the firmware Platform Key.

## Build and verify

Run the wrapper from the `dcent-toolbox` repository root. A production build
requires this packaging tree to be committed and clean, requires signing
material outside the repository, rejects identical Secure Boot/PCR keys,
rejects development/test certificate subjects, and requires at least 180 days
of certificate validity:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
  -File packaging/nano3-authority-image/build-image.ps1 `
  -SecureBootKey C:\secure-custody\authority-image-db.key `
  -SecureBootCertificate C:\secure-custody\authority-image-db.crt `
  -PcrKey C:\secure-custody\authority-pcr.key `
  -PcrCertificate C:\secure-custody\authority-pcr.crt `
  -OutputDirectory C:\release\dcent-nano3-authority
```

For an explicitly non-production working-tree build, append `-Development`.
`-KeepBuildVolume` retains the randomly named build volume after success or
failure for diagnosis; otherwise the wrapper removes it.

The wrapper performs the pinned image build, emits deterministic build
metadata, a canonical release-identity document, and SHA-256 checksums, runs
`verify-image.sh`, boots the exact disk in
QEMU through explicitly enrolled OVMF Secure Boot with a fresh software TPM,
rejects degraded boot diagnostics, exports only after both gates pass, and
rechecks the exported checksums. The output directory must be empty.

`dcent-nano3-authority_0.1.0.identity.json` removes manual transcription from
the later signed image profile. It binds the full disk, UKI and its measured
components, rootfs and verity identities, exact TPM quote tools, build source,
build mode, and the two signing-certificate digests. The offline verifier
recomputes this document from the image artifacts and requires byte equality.
It deliberately contains no firmware, TPM AK, baseline PCR, Secure Boot
database, durable-storage, or production-custody claims; those values can only
come from the selected physical authority specimen and its provisioning
evidence.

After physical qualification, compile the package-signable image profile with
the offline CLI. Both inputs must be canonical real files, the release identity
must be a production build, its two signer identities must match the physical
qualification, and the output must not already exist:

```powershell
python -m `
  dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_image_release_main `
  --identity C:\release\dcent-nano3-authority_0.1.0.identity.json `
  --qualification C:\ceremony\authority-image-qualification.json `
  --output C:\ceremony\authority-image-profile.json
```

The qualification binds distinct evidence digests for platform firmware,
Secure Boot enrollment, TPM AK provisioning, baseline event logs, and journal
storage. The compiler places the canonical qualification SHA-256 in image
profile v4. Package v11 retains the exact canonical qualification as a signed,
read-only payload and independently checks every profile/qualification join,
so the deployed authority keeps the record its deployment signature depends
on. It does not claim that a qualification is genuine; verification and
custody of the named raw evidence remain part of the two-witness physical
ceremony.

Pinned inputs:

- mkosi v26 commit `84af20892b61c8e177e391f997ded8b4cb5514f2`;
- Debian trixie snapshot `20260823T000000Z`;
- tpm2-tools v5.8 commit `bc25f7149372002d4d595195b2d09a1a6d18bca1`;
- YubiHSM Python package `3.1.2` by exact wheel hash;
- Ubuntu 24.04 toolchain base by OCI digest.

An image build is evidence of software composition only. It does not prove
production key custody, firmware enrollment, TPM/HSM provisioning, PTP lock,
rollback-protected journal storage, a deployed authority, miner contact, or
mutation authorization.

`verify-image.sh` performs the offline artifact verification. The separate
`qemu-smoke-test.sh OUTPUT_DIRECTORY SECURE_BOOT_CERTIFICATE` test explicitly
enrolls the supplied certificate into temporary OVMF PK, KEK, and db stores,
boots the disk through Secure Boot with a fresh software TPM, requires the
dm-verity root and serial login target, and rejects degraded boot diagnostics.
