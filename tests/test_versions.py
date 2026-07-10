"""Version-channel regression pins."""

from dcent_toolbox.core import versions


def test_default_firmware_release_channel_is_dcent_os_family():
    assert versions.GITHUB_REPO == "DCentralTech/DCENT_OS"
    assert versions.GITHUB_RELEASES_URL == "https://api.github.com/repos/DCentralTech/DCENT_OS/releases"
    assert "niccolosottile/DCENT_axe" not in versions.GITHUB_RELEASES_URL
