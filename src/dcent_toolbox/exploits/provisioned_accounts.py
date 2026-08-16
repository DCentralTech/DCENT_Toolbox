# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Image-derived provisioned-account extraction.

Motivated by Pouliquen et al., "Firmware Distribution as Attack Surface"
(arXiv:2605.03770v2, 2026), whose validated finding is that the public firmware
artifact reflects the deployed device, and that manufacturers ship **provisioned
named login accounts** (e.g. Iceriver AL0's ``Miner168861``) with a persistent
password hash and an active SSH service. Such accounts are frequently NOT in any
default-credential dictionary — they must be read out of the image itself
(``/etc/passwd`` + ``/etc/shadow``) and their hash recovered offline.

For D-Central's *legitimate-owner install* path this is a credential **source**,
not a guess: given an already-unpacked firmware rootfs (see
``firmware_unpacker``), enumerate the provisioned login accounts so they can be
tried as SSH install credentials — after the shadow hash is recovered offline.

This module does NOT contact a device, does NOT crack hashes, and does NOT
fabricate any credential. It only parses filesystem artifacts the operator has
already extracted from a firmware image they are authorized to work with.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

# System accounts we never treat as an install foothold candidate. `root` is
# handled separately (it is a login account but its foothold status depends on
# shell + shadow, which we evaluate) — everything below is pure OS plumbing.
_SYSTEM_LOGINS: frozenset[str] = frozenset(
    {
        "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news",
        "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats",
        "nobody", "systemd-network", "messagebus", "sshd", "ntp", "dbus",
        "avahi", "dnsmasq", "ftp", "operator", "shutdown", "halt", "adm",
    }
)

# Shells that mean "this account cannot get an interactive/SSH session".
# A provisioned foothold needs a REAL shell; these are the deliberate locks.
_NOLOGIN_SHELLS: frozenset[str] = frozenset(
    {
        "/bin/false", "/usr/bin/false", "/sbin/nologin", "/usr/sbin/nologin",
        "/bin/nologin", "/dev/null", "",
    }
)

# Shadow field-2 values that mean "no usable password hash" (locked / absent).
# NB: a single "!" or "*" locks the account; "" means passwordless login.
_LOCKED_HASH_PREFIXES: tuple[str, ...] = ("!", "*")


@dataclass(frozen=True)
class ProvisionedAccount:
    """A login account read out of a firmware image's passwd/shadow pair."""

    username: str
    uid: int
    gid: int
    shell: str
    home: str
    gecos: str = ""
    # None  -> no shadow entry found for this user
    # ""    -> passwordless (empty hash) -> immediate SSH foothold, no crack
    # str   -> crypt(3) hash to recover offline
    shadow_hash: str | None = None

    @property
    def is_passwordless(self) -> bool:
        """Empty password hash => login with no password (highest-value)."""
        return self.shadow_hash == ""

    @property
    def is_locked(self) -> bool:
        """Hash starts with ! or * => deliberately locked, not a foothold."""
        return bool(self.shadow_hash) and self.shadow_hash.startswith(
            _LOCKED_HASH_PREFIXES
        )

    @property
    def has_login_shell(self) -> bool:
        return self.shell not in _NOLOGIN_SHELLS

    @property
    def is_foothold_candidate(self) -> bool:
        """A usable SSH install foothold.

        Requires a real login shell AND a password state we can act on:
        passwordless (login now) or a recoverable (non-locked) hash. A locked
        account or a nologin shell is not a candidate.
        """
        if not self.has_login_shell:
            return False
        if self.shadow_hash is None:
            # passwd says login shell but no shadow entry — depends on the
            # image; treat as a weak candidate only if uid indicates a human.
            return self.uid == 0 or self.uid >= 1000
        return self.is_passwordless or not self.is_locked

    def to_dict(self) -> dict:
        return {
            "username": self.username,
            "uid": self.uid,
            "gid": self.gid,
            "shell": self.shell,
            "home": self.home,
            "gecos": self.gecos,
            "passwordless": self.is_passwordless,
            "locked": self.is_locked,
            "login_shell": self.has_login_shell,
            "foothold_candidate": self.is_foothold_candidate,
            # Never emit the raw hash in a dict that may be logged; only its shape.
            "has_hash": bool(self.shadow_hash),
        }


@dataclass
class ProvisionedAccountReport:
    """Result of scanning one extracted rootfs."""

    rootfs: str
    passwd_found: bool = False
    shadow_found: bool = False
    accounts: list[ProvisionedAccount] = field(default_factory=list)

    @property
    def foothold_candidates(self) -> list[ProvisionedAccount]:
        """Login accounts usable as install footholds, best-first.

        Ordering: passwordless first, then human UIDs (>=1000), then root,
        then remaining — i.e. least-effort footholds surface first.
        """
        cands = [a for a in self.accounts if a.is_foothold_candidate]

        def rank(a: ProvisionedAccount) -> tuple[int, int]:
            if a.is_passwordless:
                tier = 0
            elif a.uid >= 1000:
                tier = 1
            elif a.uid == 0:
                tier = 2
            else:
                tier = 3
            return (tier, a.uid)

        return sorted(cands, key=rank)

    def to_credentials(
        self,
        passwords: list[str] | None = None,
    ) -> list[tuple[str, str]]:
        """Materialize foothold accounts into concrete ``(user, password)`` SSH
        trial pairs for ``core.credentials.get_credentials(extra_creds=...)``.

        The paper's insight is that the **username** is usually the non-obvious
        part (``Miner168861``), not the password — so for an account whose hash
        we have not yet cracked, we pair its username with each candidate
        password. A passwordless account yields ``(user, "")`` directly and is
        emitted first. Ordering follows ``foothold_candidates`` (best-first);
        the result is de-duplicated with order preserved.

        ``passwords`` defaults to the common weak-password set; pass the cracked
        password(s) once recovered to promote the exact pair to the front.
        """
        if passwords is None:
            passwords = ["", "root", "admin", "dcentral", "miner", "123456"]

        pairs: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()

        def _add(pair: tuple[str, str]) -> None:
            if pair not in seen:
                seen.add(pair)
                pairs.append(pair)

        for acct in self.foothold_candidates:
            if acct.is_passwordless:
                _add((acct.username, ""))
                continue
            for pw in passwords:
                _add((acct.username, pw))
        return pairs

    def credential_seeds(self) -> list[tuple[str, str | None]]:
        """(username, password?) pairs to feed the credential/crack flow.

        A passwordless account yields ``(user, "")``. An account with a
        recoverable hash yields ``(user, None)`` — the caller hands the hash to
        an offline cracker and fills the password in once recovered.
        """
        seeds: list[tuple[str, str | None]] = []
        for a in self.foothold_candidates:
            seeds.append((a.username, "" if a.is_passwordless else None))
        return seeds

    def to_dict(self) -> dict:
        return {
            "rootfs": self.rootfs,
            "passwd_found": self.passwd_found,
            "shadow_found": self.shadow_found,
            "account_count": len(self.accounts),
            "foothold_count": len(self.foothold_candidates),
            "accounts": [a.to_dict() for a in self.accounts],
        }


def parse_passwd(text: str) -> dict[str, ProvisionedAccount]:
    """Parse ``/etc/passwd`` text into username -> ProvisionedAccount (no hash)."""
    out: dict[str, ProvisionedAccount] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, uid_s, gid_s, gecos, home, shell = parts[:7]
        if not name:
            continue
        try:
            uid = int(uid_s)
            gid = int(gid_s)
        except ValueError:
            continue
        out[name] = ProvisionedAccount(
            username=name,
            uid=uid,
            gid=gid,
            shell=shell,
            home=home,
            gecos=gecos,
        )
    return out


def parse_shadow(text: str) -> dict[str, str]:
    """Parse ``/etc/shadow`` text into username -> password-hash field (field 2)."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 2:
            continue
        name = parts[0]
        if name:
            out[name] = parts[1]
    return out


def _merge(
    passwd: dict[str, ProvisionedAccount],
    shadow: dict[str, str],
    include_system: bool,
) -> list[ProvisionedAccount]:
    accounts: list[ProvisionedAccount] = []
    for name, acct in passwd.items():
        if not include_system and name in _SYSTEM_LOGINS:
            continue
        shadow_hash = shadow.get(name)  # None if no shadow entry
        accounts.append(
            ProvisionedAccount(
                username=acct.username,
                uid=acct.uid,
                gid=acct.gid,
                shell=acct.shell,
                home=acct.home,
                gecos=acct.gecos,
                shadow_hash=shadow_hash,
            )
        )
    return accounts


def extract_from_text(
    passwd_text: str,
    shadow_text: str | None = None,
    include_system: bool = False,
    rootfs: str = "<in-memory>",
) -> ProvisionedAccountReport:
    """Extract provisioned accounts from raw passwd/shadow text.

    ``shadow_text`` is optional — many partial firmware artifacts omit
    ``/etc/shadow``; the report still lists login accounts (with ``shadow_hash``
    None) so the operator knows what to hunt for.
    """
    passwd = parse_passwd(passwd_text)
    shadow = parse_shadow(shadow_text) if shadow_text else {}
    report = ProvisionedAccountReport(
        rootfs=rootfs,
        passwd_found=bool(passwd),
        shadow_found=bool(shadow),
    )
    report.accounts = _merge(passwd, shadow, include_system)
    return report


def extract_from_rootfs(
    rootfs_dir: str | Path,
    include_system: bool = False,
) -> ProvisionedAccountReport:
    """Scan an already-extracted firmware rootfs for provisioned accounts.

    Looks for ``etc/passwd`` and ``etc/shadow`` relative to ``rootfs_dir``.
    Does not descend into the network; reads local files only. Missing files
    are reported (``passwd_found``/``shadow_found`` flags), never raised.
    """
    root = Path(rootfs_dir)
    passwd_path = root / "etc" / "passwd"
    shadow_path = root / "etc" / "shadow"

    if not passwd_path.is_file():
        return ProvisionedAccountReport(rootfs=str(root))

    passwd_text = passwd_path.read_text(encoding="utf-8", errors="replace")
    shadow_text: str | None = None
    if shadow_path.is_file():
        shadow_text = shadow_path.read_text(encoding="utf-8", errors="replace")

    return extract_from_text(
        passwd_text,
        shadow_text,
        include_system=include_system,
        rootfs=str(root),
    )
