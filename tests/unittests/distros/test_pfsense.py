# This file is part of cloud-init. See LICENSE file for license information.
import base64
import json
import shutil
from unittest import mock

import pytest

from cloudinit import helpers
from cloudinit.distros import pfsense as pfsense_distro
from cloudinit.distros import pfsense_config
from cloudinit.distros.pfsense_config import RESULT_MARKER, PfSenseConfig
from tests.unittests.distros import _get_distro
from tests.unittests.helpers import cloud_init_project_dir

FACTORY = cloud_init_project_dir("tests/data/pfsense/config.factory-2.7.2.xml")
M = "cloudinit.distros.pfsense."


@pytest.fixture
def config(tmp_path, monkeypatch):
    """A writable copy of the factory config plus the base image's sudo
    group. Commits write the tree straight back (standing in for pfSense's
    write_config()), so later sessions see earlier edits."""
    path = tmp_path / "config.xml"
    shutil.copy(FACTORY, path)
    monkeypatch.setattr(pfsense_config, "CONFIG_PATH", str(path))
    with PfSenseConfig("setup", path=str(path)) as cfg:
        cfg.append(
            "system",
            "group",
            {
                "name": "sudo",
                "description": "Sudo Administrators",
                "scope": "system",
                "gid": "1997",
                "priv": "user-shell-access",
            },
        )
        cfg.commit = lambda: None
    with open(path, "wb") as f:
        f.write(cfg.serialize())

    def fake_commit(self):
        with open(self.path, "wb") as f:
            f.write(self.serialize())
        self._dirty = False

    monkeypatch.setattr(PfSenseConfig, "commit", fake_commit)
    return str(path)


@pytest.fixture
def applied():
    with mock.patch(M + "_apply_accounts") as m:
        yield m


@pytest.fixture
def distro():
    return _get_distro("pfsense")


def read(path):
    return PfSenseConfig("read", path=path)


def user_el(path, name):
    for el in read(path).findall("system/user"):
        if el.findtext("name") == name:
            return el
    return None


def group_members(path, name):
    for el in read(path).findall("system/group"):
        if el.findtext("name") == name:
            return [m.text for m in el.findall("member")]
    return None


class TestAddUser:
    def test_add_user_allocates_uid_and_joins_group(
        self, config, applied, distro
    ):
        assert distro.add_user("ansible", groups="sudo", gecos="Ansible")
        user = user_el(config, "ansible")
        assert user.findtext("uid") == "2000"
        assert user.findtext("scope") == "user"
        assert user.findtext("descr") == "Ansible"
        # pfSense skips users without a hash, so a locked one is set.
        assert user.findtext("bcrypt-hash") == "!"
        assert read(config).get_text("system/nextuid") == "2001"
        assert group_members(config, "sudo") == ["2000"]
        applied.assert_called()

    def test_existing_user_returns_false(self, config, applied, distro):
        assert distro.add_user("ansible")
        assert distro.add_user("ansible") is False
        assert len(read(config).findall("system/user")) == 2  # admin + ansible

    def test_missing_group_is_created(self, config, applied, distro):
        distro.add_user("bob", groups=["sudo", "netops"])
        assert group_members(config, "netops") == ["2000"]
        assert read(config).get_text("system/nextgid") == "2001"
        netops = [
            g
            for g in read(config).findall("system/group")
            if g.findtext("name") == "netops"
        ][0]
        assert netops.findtext("scope") == "local"
        assert netops.findtext("gid") == "2000"

    def test_missing_group_skipped_without_create_groups(
        self, config, applied, distro, caplog
    ):
        distro.add_user("bob", groups="netops", create_groups=False)
        assert group_members(config, "netops") is None
        assert "group does not exist" in caplog.text

    def test_hashed_passwd_and_expiry(self, config, applied, distro):
        distro.add_user("bob", passwd="$2y$10$abc", expiredate="2027-03-31")
        user = user_el(config, "bob")
        assert user.findtext("bcrypt-hash") == "$2y$10$abc"
        assert user.findtext("expires") == "03/31/2027"

    def test_unsupported_hash_is_ignored(self, config, applied, distro):
        distro.add_user("bob", passwd="$1$md5stuff")
        assert user_el(config, "bob").findtext("bcrypt-hash") == "!"


class TestCreateUser:
    def test_lab_netspec_userdata(self, config, applied, distro):
        """The user the lab-netspec chart sends at build time."""
        hashed = RESULT_MARKER + '{"bcrypt-hash": "$2y$10$fromphp"}'
        with mock.patch(M + "run_php", return_value="..\n" + hashed) as m_php:
            with mock.patch.object(distro, "write_sudo_rules") as m_sudo:
                distro.create_user(
                    "ansible",
                    plain_text_passwd="s3cret",
                    lock_passwd=False,
                    sudo="ALL=(ALL) NOPASSWD:ALL",
                    groups="sudo",
                )
        # Hashed by pfSense's own function, password on stdin only.
        assert m_php.call_args.kwargs["data"] == "s3cret"
        assert "local_user_set_password" in m_php.call_args.args[0]
        user = user_el(config, "ansible")
        assert user.findtext("bcrypt-hash") == "$2y$10$fromphp"
        assert group_members(config, "sudo") == ["2000"]
        m_sudo.assert_called_once_with("ansible", "ALL=(ALL) NOPASSWD:ALL")

    def test_default_lock_keeps_hash_recoverable(
        self, config, applied, distro
    ):
        distro.create_user("bob", passwd="$2y$10$abc")
        assert user_el(config, "bob").findtext("bcrypt-hash") == "!$2y$10$abc"

    def test_ssh_keys_go_to_config(self, config, applied, distro):
        with mock.patch("cloudinit.ssh_util.setup_user_keys") as m_keys:
            distro.create_user(
                "bob", ssh_authorized_keys=["ssh-ed25519 AAAA one", "k2"]
            )
        m_keys.assert_not_called()
        encoded = user_el(config, "bob").findtext("authorizedkeys")
        assert base64.b64decode(encoded).decode() == (
            "ssh-ed25519 AAAA one\nk2\n"
        )


class TestPasswords:
    def test_set_hashed_sha512_replaces_bcrypt(self, config, applied, distro):
        distro.add_user("bob", passwd="$2y$10$abc")
        assert distro.set_passwd("bob", "$6$salt$hash", hashed=True)
        user = user_el(config, "bob")
        assert user.findtext("sha512-hash") == "$6$salt$hash"
        assert user.find("bcrypt-hash") is None

    def test_set_unsupported_hash_refused(self, config, applied, distro):
        distro.add_user("bob")
        assert distro.set_passwd("bob", "$1$x", hashed=True) is False

    def test_set_passwd_unknown_user(self, config, applied, distro):
        assert distro.set_passwd("nobody", "$6$x$y", hashed=True) is False

    def test_lock_unlock_round_trip(self, config, applied, distro):
        distro.add_user("bob", passwd="$2y$10$abc")
        distro.lock_passwd("bob")
        assert user_el(config, "bob").findtext("bcrypt-hash") == "!$2y$10$abc"
        distro.lock_passwd("bob")  # idempotent
        assert user_el(config, "bob").findtext("bcrypt-hash") == "!$2y$10$abc"
        distro.unlock_passwd("bob")
        assert user_el(config, "bob").findtext("bcrypt-hash") == "$2y$10$abc"
        assert user_el(config, "bob").find("disabled") is None

    def test_unlock_without_password_keeps_lock(
        self, config, applied, distro, caplog
    ):
        distro.add_user("bob")
        distro.unlock_passwd("bob")
        assert user_el(config, "bob").findtext("bcrypt-hash") == "!"
        assert "no password to unlock" in caplog.text

    def test_expire_is_a_warning_only(self, config, applied, distro, caplog):
        distro.add_user("bob", passwd="$2y$10$abc")
        before = open(config, "rb").read()
        distro.expire_passwd("bob")
        assert open(config, "rb").read() == before
        assert "no forced password change" in caplog.text

    def test_chpasswd_sets_each_pair(self, config, applied, distro):
        distro.add_user("a")
        distro.add_user("b")
        distro.chpasswd([("a", "$6$1$1"), ("b", "$6$2$2")], hashed=True)
        assert user_el(config, "a").findtext("sha512-hash") == "$6$1$1"
        assert user_el(config, "b").findtext("sha512-hash") == "$6$2$2"


class TestGroups:
    def test_create_group_with_members(self, config, applied, distro):
        distro.add_user("a")
        distro.create_group("netops", members=["a", "ghost"])
        assert group_members(config, "netops") == ["2000"]

    def test_existing_group_only_gains_members(self, config, applied, distro):
        distro.add_user("a")
        distro.create_group("sudo", members="a")
        distro.create_group("sudo", members="a")
        assert group_members(config, "sudo") == ["2000"]
        assert read(config).get_text("system/nextgid") == "2000"


class TestHostname:
    def test_write_and_read_hostname(self, config, distro):
        distro._write_hostname("fw1", None)
        assert distro._read_hostname(None) == "fw1"
        assert read(config).get_text("system/domain") == "home.arpa"

    def test_fqdn_sets_domain(self, config, distro):
        distro._write_hostname("fw1.lab.example", None)
        assert read(config).get_text("system/hostname") == "fw1"
        assert read(config).get_text("system/domain") == "lab.example"

    def test_apply_hostname_uses_pfsense(self, distro):
        with mock.patch(M + "php_apply") as m_apply:
            distro._apply_hostname("fw1")
        assert "system_hostname_configure();" in m_apply.call_args.args[0]
        assert m_apply.call_args.kwargs["includes"] == ["system.inc"]

    def test_read_hostname_default_when_unreadable(self, tmp_path, distro):
        with mock.patch.object(
            pfsense_config, "CONFIG_PATH", str(tmp_path / "missing.xml")
        ):
            assert distro._read_hostname(None, default="x") == "x"


def test_accounts_apply_runs_local_reset_accounts():
    with mock.patch(M + "php_apply") as m_apply:
        pfsense_distro._apply_accounts()
    m_apply.assert_called_once_with(
        "local_reset_accounts();", includes=["auth.inc"]
    )


def test_no_fallback_network_config(distro, caplog):
    """A generated fallback (DHCP on one NIC) would wipe pfSense's interface
    assignments, so the distro never offers one."""
    assert distro.generate_fallback_config() is None
    assert "leaving pfSense's interface config unchanged" in caplog.text


class TestNetworkConfigOnNewInstance:
    """A deploy (new VM object, so a new instance-id) with the build's
    network config must not re-render; a real change must."""

    NETCFG = {
        "version": 2,
        "ethernets": {"eth0": {"addresses": ["10.0.0.1/24"]}},
    }

    @pytest.fixture
    def setup(self, tmp_path, distro):
        distro._paths = helpers.Paths({"cloud_dir": str(tmp_path)})
        data = tmp_path / "data"
        data.mkdir()

        def instances(previous, current, previous_cfg):
            (data / "previous-instance-id").write_text(previous + "\n")
            (data / "instance-id").write_text(current + "\n")
            if previous_cfg is not None:
                d = tmp_path / "instances" / previous
                d.mkdir(parents=True)
                (d / "network-config.json").write_text(
                    json.dumps(previous_cfg)
                )

        return instances

    def test_unchanged_config_is_not_rendered(self, setup, distro, caplog):
        setup("build-iid", "deploy-iid", self.NETCFG)
        with mock.patch(
            "cloudinit.distros.freebsd.Distro.apply_network_config"
        ) as m:
            assert distro.apply_network_config(dict(self.NETCFG)) is False
        m.assert_not_called()
        assert "unchanged from the previous instance" in caplog.text

    def test_changed_config_is_rendered(self, setup, distro):
        setup("build-iid", "seat-iid", {"version": 2, "ethernets": {}})
        with mock.patch(
            "cloudinit.distros.freebsd.Distro.apply_network_config",
            return_value=False,
        ) as m:
            distro.apply_network_config(self.NETCFG)
        m.assert_called_once()

    def test_first_instance_is_rendered(self, setup, distro):
        setup("", "build-iid", None)
        with mock.patch(
            "cloudinit.distros.freebsd.Distro.apply_network_config",
            return_value=False,
        ) as m:
            distro.apply_network_config(self.NETCFG)
        m.assert_called_once()

    def test_missing_previous_config_is_rendered(self, setup, distro):
        setup("build-iid", "deploy-iid", None)
        with mock.patch(
            "cloudinit.distros.freebsd.Distro.apply_network_config",
            return_value=False,
        ) as m:
            distro.apply_network_config(self.NETCFG)
        m.assert_called_once()
