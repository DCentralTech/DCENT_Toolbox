# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for image-derived provisioned-account extraction.

Realizes the arXiv:2605.03770 finding: manufacturer-provisioned named accounts
(e.g. Iceriver AL0's ``Miner168861``) live in the firmware image and are an SSH
install foothold once their shadow hash is recovered offline. All fixtures are
synthetic; no real vendor hash is reproduced.
"""

from __future__ import annotations

from pathlib import Path

from dcent_toolbox.exploits.provisioned_accounts import (
    ProvisionedAccount,
    extract_from_rootfs,
    extract_from_text,
    parse_passwd,
    parse_shadow,
)


# A synthetic Bitmain-BB-shaped passwd: root is /bin/false-locked for SSH, but a
# provisioned non-root 'miner' account has a real shell (the lab unit foothold shape).
_PASSWD_BB = """\
root:x:0:0:root:/root:/bin/false
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sshd:x:22:22:sshd:/var/run/sshd:/usr/sbin/nologin
miner:x:1000:1000:miner:/home/miner:/bin/sh
"""

# Iceriver-AL0-shaped: a provisioned named account with a login shell.
_PASSWD_PROVISIONED = """\
root:x:0:0:root:/root:/bin/sh
Miner168861:x:1000:1000:factory:/home/Miner168861:/bin/sh
"""

_SHADOW_PROVISIONED = """\
root:!:19000:0:99999:7:::
Miner168861:$6$abc$SYNTHETIChashNOTaREALvendorHASH0123456789:19000:0:99999:7:::
"""


def test_parse_passwd_basic():
    accounts = parse_passwd(_PASSWD_BB)
    assert set(accounts) == {"root", "daemon", "sshd", "miner"}
    assert accounts["miner"].uid == 1000
    assert accounts["miner"].shell == "/bin/sh"
    assert accounts["root"].shell == "/bin/false"


def test_parse_passwd_skips_malformed_and_comments():
    text = "# comment\n\nbadline\nok:x:1000:1000::/home/ok:/bin/sh\n"
    accounts = parse_passwd(text)
    assert set(accounts) == {"ok"}


def test_parse_shadow_basic():
    shadow = parse_shadow(_SHADOW_PROVISIONED)
    assert shadow["root"] == "!"
    assert shadow["Miner168861"].startswith("$6$")


def test_root_nologin_shell_is_not_a_foothold():
    report = extract_from_text(_PASSWD_BB, include_system=True)
    root = next(a for a in report.accounts if a.username == "root")
    assert root.has_login_shell is False
    assert root.is_foothold_candidate is False


def test_system_accounts_excluded_by_default():
    report = extract_from_text(_PASSWD_BB)
    names = {a.username for a in report.accounts}
    assert "daemon" not in names
    assert "sshd" not in names
    assert "miner" in names


def test_miner_account_is_foothold_candidate():
    report = extract_from_text(_PASSWD_BB)
    miner = next(a for a in report.accounts if a.username == "miner")
    assert miner.is_foothold_candidate is True
    # No shadow provided -> hash is None, human UID -> still a (weak) candidate.
    assert miner.shadow_hash is None


def test_provisioned_named_account_with_hash():
    report = extract_from_text(_PASSWD_PROVISIONED, _SHADOW_PROVISIONED)
    assert report.passwd_found and report.shadow_found
    acct = next(a for a in report.accounts if a.username == "Miner168861")
    assert acct.is_foothold_candidate is True
    assert acct.is_locked is False
    assert acct.is_passwordless is False
    assert acct.shadow_hash.startswith("$6$")


def test_locked_root_excluded_from_candidates():
    report = extract_from_text(_PASSWD_PROVISIONED, _SHADOW_PROVISIONED)
    cands = {a.username for a in report.foothold_candidates}
    assert "root" not in cands  # root:! is locked
    assert "Miner168861" in cands


def test_passwordless_account_ranks_first():
    passwd = "alpha:x:1000:1000::/home/alpha:/bin/sh\nbeta:x:1001:1001::/home/beta:/bin/sh\n"
    shadow = "alpha:$6$x$hash:1::::::\nbeta::1::::::\n"  # beta is passwordless
    report = extract_from_text(passwd, shadow)
    cands = report.foothold_candidates
    assert cands[0].username == "beta"
    assert cands[0].is_passwordless is True


def test_credential_seeds_shape():
    report = extract_from_text(_PASSWD_PROVISIONED, _SHADOW_PROVISIONED)
    seeds = report.credential_seeds()
    assert ("Miner168861", None) in seeds  # hash present -> crack offline
    passwd = "beta:x:1001:1001::/home/beta:/bin/sh\n"
    shadow = "beta::1::::::\n"
    seeds2 = extract_from_text(passwd, shadow).credential_seeds()
    assert ("beta", "") in seeds2  # passwordless -> empty password


def test_to_dict_never_leaks_raw_hash():
    report = extract_from_text(_PASSWD_PROVISIONED, _SHADOW_PROVISIONED)
    d = report.to_dict()
    blob = str(d)
    assert "SYNTHETIC" not in blob  # raw hash must not appear
    acct = next(a for a in d["accounts"] if a["username"] == "Miner168861")
    assert acct["has_hash"] is True


def test_extract_from_rootfs(tmp_path: Path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text(_PASSWD_PROVISIONED)
    (etc / "shadow").write_text(_SHADOW_PROVISIONED)
    report = extract_from_rootfs(tmp_path)
    assert report.passwd_found and report.shadow_found
    assert "Miner168861" in {a.username for a in report.foothold_candidates}


def test_extract_from_rootfs_missing_passwd(tmp_path: Path):
    report = extract_from_rootfs(tmp_path)
    assert report.passwd_found is False
    assert report.accounts == []


def test_extract_from_rootfs_passwd_only(tmp_path: Path):
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "passwd").write_text(_PASSWD_BB)
    report = extract_from_rootfs(tmp_path)
    assert report.passwd_found is True
    assert report.shadow_found is False
    # Login accounts still enumerated so the operator knows what to hunt for.
    assert "miner" in {a.username for a in report.accounts}


def test_to_credentials_passwordless_first():
    passwd = "beta:x:1001:1001::/home/beta:/bin/sh\n"
    shadow = "beta::1::::::\n"  # passwordless
    creds = extract_from_text(passwd, shadow).to_credentials()
    assert creds[0] == ("beta", "")


def test_to_credentials_pairs_username_with_passwords():
    report = extract_from_text(_PASSWD_PROVISIONED, _SHADOW_PROVISIONED)
    creds = report.to_credentials(passwords=["root", "dcentral"])
    # Provisioned username paired with each candidate password; root:! excluded.
    assert ("Miner168861", "root") in creds
    assert ("Miner168861", "dcentral") in creds
    assert not any(u == "root" for u, _ in creds)


def test_to_credentials_feeds_get_credentials():
    from dcent_toolbox.core.credentials import get_credentials

    report = extract_from_text(_PASSWD_PROVISIONED, _SHADOW_PROVISIONED)
    extra = report.to_credentials(passwords=["dcentral"])
    creds = get_credentials(extra_creds=extra)
    # Image-derived pair is tried before the universal defaults.
    assert creds.index(("Miner168861", "dcentral")) < creds.index(("root", "root"))
    # And the universal defaults still follow (no regression).
    assert ("miner", "miner") in creds


def test_get_credentials_unchanged_without_extra():
    from dcent_toolbox.core.credentials import get_credentials

    base = get_credentials()
    assert base[0] == ("miner", "miner")  # unchanged default ordering


def test_no_login_shell_variants():
    for shell in ("/bin/false", "/sbin/nologin", "/usr/sbin/nologin", ""):
        acct = ProvisionedAccount("u", 1000, 1000, shell, "/home/u")
        assert acct.has_login_shell is False
        assert acct.is_foothold_candidate is False
