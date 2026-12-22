"""package_manager comes from os-release; reboot_required is only a fact on hosts that publish /run/reboot-required."""
from __future__ import annotations

import pytest

import agent_config
from collectors import system


@pytest.mark.parametrize("release, expected", [
    ({"ID": "debian"}, "apt"),
    ({"ID": "ubuntu", "ID_LIKE": "debian"}, "apt"),
    ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}, "apt"),
    ({"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.9"}, "dnf"),
    ({"ID": "amzn", "ID_LIKE": "fedora", "VERSION_ID": "2023"}, "dnf"),
    ({"ID": "amzn", "ID_LIKE": "centos rhel fedora", "VERSION_ID": "2"}, "yum"),
    ({"ID": "centos", "ID_LIKE": "rhel fedora", "VERSION_ID": "7"}, "yum"),
    ({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse"}, "zypper"),
    ({"ID": "alpine"}, "apk"),
    ({"ID": "arch"}, "pacman"),
    ({"ID": "void"}, "xbps"),
    ({"ID": "nixos"}, None),
    ({}, None),
])
def test_package_manager_follows_the_distro_family(release, expected):
    assert system._package_manager(release) == expected


def test_reboot_required_is_true_when_the_debian_marker_exists(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)
    (tmp_path / "run").mkdir()
    (tmp_path / "run/reboot-required").write_text("*** System restart required ***\n")

    assert system._reboot_required({"ID": "ubuntu", "ID_LIKE": "debian"}) is True


def test_reboot_required_is_false_on_debian_without_the_marker(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)

    assert system._reboot_required({"ID": "debian"}) is False


def test_reboot_required_is_unknown_where_no_marker_is_published(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_config, "HOST_ROOT", tmp_path)

    assert system._reboot_required({"ID": "rocky", "ID_LIKE": "rhel fedora"}) is None
    assert system._reboot_required({}) is None
