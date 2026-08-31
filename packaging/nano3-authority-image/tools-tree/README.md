# Pinned mkosi tools tree

This configuration builds mkosi's standard Linux build-tools tree from the
dated Debian `testing` snapshot `20260615T000000Z`. The target remains stable
Debian trixie on its later security snapshot; the separate tools tree supplies
systemd 260.1 because signed PCR policy generation requires systemd 258 or
newer and systemd 261 removed the `systemd-measure` executable expected by
mkosi 26. The tree must live in the
Linux-native `dcent-nano3-authority-mkosi-tools` Docker volume at
`/var/lib/dcent/nano3-authority-mkosi-tools/tree-systemd260`; placing it on an NTFS bind
mount is unsupported because Debian contains case-sensitive paths and Unix
symlinks that Windows cannot preserve faithfully.
