# This file is part of cloud-init. See LICENSE file for license information.
"""pfSense distro.

pfSense is FreeBSD underneath, but it owns its accounts and hostname: they
live in /cf/conf/config.xml, and pfSense regenerates the OS-level accounts,
home directories and authorized_keys from that file on every boot
(``local_reset_accounts()``). So this distro edits config.xml (through
:class:`PfSenseConfig`, which commits via pfSense's own ``write_config()``)
and then asks pfSense to apply it, instead of calling ``pw`` directly.
"""

import base64
import json
import logging
import os
from datetime import datetime
from typing import List, Optional

import cloudinit.distros.freebsd
from cloudinit.distros.pfsense_config import (
    RESULT_MARKER,
    PfSenseConfig,
    PfSenseConfigError,
    php_apply,
    php_result,
    run_php,
)

LOG = logging.getLogger(__name__)

# Password hash elements pfSense recognizes on a <user>, newest first.
HASH_FIELDS = ("bcrypt-hash", "sha512-hash", "md5-hash", "password")

# Prefix that makes a stored hash unusable for password login while keeping
# the account itself (and SSH key login) working. pfSense's own <disabled/>
# would lock the whole account, which is not what lock_passwd means.
LOCKED_PREFIX = "!"

# Hash a password with pfSense's own function, so the result follows the
# configured algorithm (system/webgui/pwhash: bcrypt by default, or sha512).
# The password arrives on stdin, never on the command line.
_HASH_PHP = (
    """<?php
require_once("/etc/inc/config.inc");
require_once("/etc/inc/auth.inc");
$password = stream_get_contents(STDIN);
$user = array();
local_user_set_password($user, $password);
unset($user["password"]);
echo "%s" . json_encode($user) . "\\n";
"""
    % RESULT_MARKER
)


def _apply_accounts() -> None:
    """Have pfSense rebuild OS users and groups from config.xml."""
    php_apply("local_reset_accounts();", includes=["auth.inc"])


def _hash_field(hashed: str) -> Optional[str]:
    """Which <user> element a pre-hashed password belongs in."""
    if hashed.startswith(("$2y$", "$2b$", "$2a$")):
        return "bcrypt-hash"
    if hashed.startswith("$6$"):
        return "sha512-hash"
    return None


def _as_list(value) -> List[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    return [str(v).strip() for v in value]


class Distro(cloudinit.distros.freebsd.Distro):
    """pfSense: FreeBSD with accounts and hostname kept in config.xml."""

    # pfSense creates user homes under /home, not /usr/home.
    home_dir = "/home"

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def _find(cfg: PfSenseConfig, kind: str, name: str):
        for el in cfg.findall("system/%s" % kind):
            if el.findtext("name") == name:
                return el
        return None

    @staticmethod
    def _allocate_id(cfg: PfSenseConfig, counter: str) -> str:
        """Take the next uid/gid from system/nextuid or system/nextgid."""
        current = cfg.get_text("system/%s" % counter)
        if not current:
            raise PfSenseConfigError("config.xml has no system/%s" % counter)
        cfg.set_text("system/%s" % counter, str(int(current) + 1))
        return current

    @staticmethod
    def _set_hash(cfg: PfSenseConfig, user, field: str, value: str) -> None:
        for f in HASH_FIELDS:
            if f != field:
                cfg.remove_child(user, f)
        cfg.set_child_text(user, field, value)

    @staticmethod
    def _current_hash(user):
        for f in HASH_FIELDS:
            el = user.find(f)
            if el is not None and el.text:
                return f, el.text
        return None, None

    # -- users and groups -------------------------------------------------

    def add_user(self, name, **kwargs) -> bool:
        """Add ``name`` to config.xml. Returns False if it already exists.

        Handles ``gecos``, ``groups``, ``uid``, ``expiredate`` and ``passwd``
        (a pre-hashed password). ``create_user`` handles the rest.
        """
        if not name:
            LOG.warning("Unable to create a pfSense user with no name")
            return False

        groups = _as_list(kwargs.get("groups"))
        if groups and kwargs.get("create_groups", True):
            # Like upstream, create missing groups first (each in its own
            # commit, so the user session below sees them).
            existing = {
                el.findtext("name")
                for el in PfSenseConfig("read").findall("system/group")
            }
            for group_name in groups:
                if group_name not in existing:
                    LOG.info("Creating missing group %s", group_name)
                    self.create_group(group_name)

        with PfSenseConfig("cloud-init: add user %s" % name) as cfg:
            if self._find(cfg, "user", name) is not None:
                LOG.info("User %s already exists, skipping.", name)
                return False

            if kwargs.get("uid") is not None:
                uid = str(kwargs["uid"])
            else:
                uid = self._allocate_id(cfg, "nextuid")

            data = {"name": name, "descr": kwargs.get("gecos") or ""}
            data["scope"] = "user"
            data["uid"] = uid
            if kwargs.get("expiredate"):
                # pfSense stores expiry as m/d/Y.
                data["expires"] = datetime.strptime(
                    str(kwargs["expiredate"]), "%Y-%m-%d"
                ).strftime("%m/%d/%Y")
            user = cfg.append("system", "user", data)

            # pfSense skips any user without a password hash when it
            # creates OS accounts, so start with an unusable one.
            hashed = kwargs.get("passwd")
            field = _hash_field(hashed) if hashed else None
            if hashed and not field:
                LOG.warning(
                    "Ignoring passwd for %s: pfSense accepts only bcrypt or"
                    " SHA-512 hashes",
                    name,
                )
            if field:
                self._set_hash(cfg, user, field, hashed)
            else:
                self._set_hash(cfg, user, "bcrypt-hash", LOCKED_PREFIX)

            for group_name in groups:
                group = self._find(cfg, "group", group_name)
                if group is None:
                    LOG.warning(
                        "Unable to add user %s to group %s: the group does"
                        " not exist in pfSense",
                        name,
                        group_name,
                    )
                    continue
                if uid not in [m.text for m in group.findall("member")]:
                    cfg.append(group, "member", uid)

            for key in ("primary_group", "homedir", "shell", "inactive"):
                if kwargs.get(key):
                    LOG.warning(
                        "Ignoring %s for %s: pfSense manages it", key, name
                    )

        _apply_accounts()
        return True

    def create_user(self, name, **kwargs):
        """Create ``name``, keeping SSH keys in config.xml.

        pfSense rewrites ``~/.ssh/authorized_keys`` from the user's
        <authorizedkeys> on every account sync, and deletes the file when that
        element is empty, so keys written straight to disk wouldn't survive.
        """
        keys = kwargs.pop("ssh_authorized_keys", None)
        if kwargs.pop("ssh_redirect_user", None):
            LOG.warning("ssh_redirect_user is not supported on pfSense")
        result = super().create_user(name, **kwargs)
        if keys:
            if isinstance(keys, str):
                keys = [keys]
            elif isinstance(keys, dict):
                keys = list(keys.values())
            self._set_authorized_keys(name, [str(k).strip() for k in keys])
        return result

    def _set_authorized_keys(self, name: str, keys: List[str]) -> None:
        encoded = base64.b64encode(
            ("\n".join(k for k in keys if k) + "\n").encode()
        ).decode()
        with PfSenseConfig("cloud-init: set SSH keys for %s" % name) as cfg:
            user = self._find(cfg, "user", name)
            if user is None:
                LOG.warning("Unable to set SSH keys: no user %s", name)
                return
            cfg.set_child_text(user, "authorizedkeys", encoded)
        _apply_accounts()

    def create_group(self, name, members=None):
        if not name:
            LOG.warning("Unable to create a pfSense group with no name")
            return
        with PfSenseConfig("cloud-init: add group %s" % name) as cfg:
            group = self._find(cfg, "group", name)
            if group is None:
                group = cfg.append(
                    "system",
                    "group",
                    {
                        "name": name,
                        "description": name,
                        "scope": "local",
                        "gid": self._allocate_id(cfg, "nextgid"),
                    },
                )
            else:
                LOG.info("Group %s already exists, adding members only.", name)
            existing = [m.text for m in group.findall("member")]
            for member in _as_list(members):
                user = self._find(cfg, "user", member)
                if user is None:
                    LOG.warning(
                        "Unable to add %s to group %s: no such user",
                        member,
                        name,
                    )
                    continue
                uid = user.findtext("uid")
                if uid not in existing:
                    cfg.append(group, "member", uid)
                    existing.append(uid)
        _apply_accounts()

    # -- passwords --------------------------------------------------------

    def set_passwd(self, user, passwd, hashed=False):
        if hashed:
            field = _hash_field(passwd)
            if not field:
                LOG.warning(
                    "Not setting password for %s: pfSense accepts only bcrypt"
                    " or SHA-512 hashes",
                    user,
                )
                return False
            value = passwd
        else:
            result = php_result(run_php(_HASH_PHP, data=str(passwd)))
            field, value = next(iter(result.items()))

        with PfSenseConfig("cloud-init: set password for %s" % user) as cfg:
            node = self._find(cfg, "user", user)
            if node is None:
                LOG.warning("Unable to set password: no user %s", user)
                return False
            self._set_hash(cfg, node, field, value)
        _apply_accounts()
        return True

    def lock_passwd(self, name):
        """Disable password login for ``name`` but keep the account."""
        with PfSenseConfig("cloud-init: lock password for %s" % name) as cfg:
            user = self._find(cfg, "user", name)
            if user is None:
                LOG.warning("Unable to lock password: no user %s", name)
                return
            field, value = self._current_hash(user)
            if value and value.startswith(LOCKED_PREFIX):
                return
            self._set_hash(
                cfg,
                user,
                field or "bcrypt-hash",
                LOCKED_PREFIX + (value or ""),
            )
        _apply_accounts()

    def unlock_passwd(self, name: str):
        with PfSenseConfig("cloud-init: unlock password for %s" % name) as cfg:
            user = self._find(cfg, "user", name)
            if user is None:
                LOG.warning("Unable to unlock password: no user %s", name)
                return
            field, value = self._current_hash(user)
            if not value or not value.startswith(LOCKED_PREFIX):
                return
            if value == LOCKED_PREFIX:
                LOG.warning(
                    "Not unlocking %s: there is no password to unlock", name
                )
                return
            self._set_hash(cfg, user, field, value[len(LOCKED_PREFIX) :])
        _apply_accounts()

    def expire_passwd(self, user):
        LOG.warning(
            "Not expiring the password for %s: pfSense has no forced"
            " password change",
            user,
        )

    # -- network ----------------------------------------------------------

    def apply_network_config(self, netconfig, bring_up=False) -> bool:
        """Render network config, unless it's the same as last instance's.

        A pfSense disk can boot as a new cloud-init instance with the same
        network config it already has: on KubeVirt 1.8 and later, every new
        VM object gets a new firmware UUID (the NoCloud instance-id), so a
        lab's deploy is a new instance even though its network config is
        the build's. Re-rendering would reassert cloud-init's fields over
        the changes configuration management made at build time, so skip
        it when nothing changed. A real change still renders.
        """
        if self._same_network_config_as_previous_instance(netconfig):
            LOG.info(
                "Network config is unchanged from the previous instance;"
                " leaving pfSense's interface config as it is"
            )
            return False
        return super().apply_network_config(netconfig, bring_up=bring_up)

    def _same_network_config_as_previous_instance(self, netconfig) -> bool:
        data_dir = self._paths.get_cpath("data")
        try:
            with open(os.path.join(data_dir, "previous-instance-id")) as f:
                previous = f.read().strip()
            with open(os.path.join(data_dir, "instance-id")) as f:
                current = f.read().strip()
        except OSError:
            return False
        if not previous or previous == current:
            return False
        path = os.path.join(
            self._paths.cloud_dir, "instances", previous, "network-config.json"
        )
        try:
            with open(path) as f:
                previous_config = json.load(f)
        except (OSError, ValueError):
            return False
        # Compare as JSON, the form cloud-init saved the previous one in.
        return previous_config == json.loads(json.dumps(netconfig))

    def generate_fallback_config(self):
        """Never render a generated fallback network config on pfSense.

        cloud-init falls back to "DHCP on the first NIC" when the datasource
        provides no network config, for example if the NoCloud seed isn't
        found on some boot. Rendering that into config.xml would drop every
        other interface assignment. pfSense already has a working config of
        its own, so leave it alone.
        """
        LOG.warning(
            "No network config from the datasource; leaving pfSense's"
            " interface config unchanged"
        )
        return None

    # -- hostname ---------------------------------------------------------

    def _write_hostname(self, hostname, filename):
        host, _, domain = str(hostname).partition(".")
        with PfSenseConfig("cloud-init: set hostname %s" % hostname) as cfg:
            cfg.set_text("system/hostname", host)
            if domain:
                cfg.set_text("system/domain", domain)

    def _read_hostname(self, filename, default=None):
        try:
            cfg = PfSenseConfig("cloud-init: read hostname")
        except PfSenseConfigError:
            return default
        return cfg.get_text("system/hostname") or default

    def _apply_hostname(self, hostname):
        php_apply(
            "system_hostname_configure();\nsystem_hosts_generate();",
            includes=["system.inc"],
        )
