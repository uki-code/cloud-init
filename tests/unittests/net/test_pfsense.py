# This file is part of cloud-init. See LICENSE file for license information.
import json
import shutil
from unittest import mock

import pytest
import yaml

from cloudinit.distros import pfsense_config
from cloudinit.distros.pfsense_config import RESULT_MARKER, PfSenseConfig
from cloudinit.net import pfsense
from cloudinit.net.network_state import parse_net_config_data
from tests.unittests.helpers import cloud_init_project_dir

FACTORY = cloud_init_project_dir("tests/data/pfsense/config.factory-2.7.2.xml")
M = "cloudinit.net.pfsense."

POD_MAC = "02:02:02:02:02:02"
MACS = {
    POD_MAC: "vtnet0",
    "02:00:00:00:10:01": "vtnet1",
    "02:00:00:00:10:02": "vtnet2",
    "02:00:00:00:10:03": "vtnet3",
    "02:00:00:00:10:04": "vtnet4",
    "02:00:00:00:10:05": "vtnet5",
}

# The shape lab-netspec renders (templates/vm-network-secret.yaml): lab
# interfaces as eth<index> with set-name, then the pod NIC named "range".
CHART = """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: DMZ_NET_1
    dhcp4: false
    addresses: [172.16.10.1/24]
    routes:
      - {to: 10.50.0.0/16, via: 172.16.10.254, metric: 100, on-link: true}
      - {to: 0.0.0.0/0, via: 172.16.10.254, metric: 100, on-link: true}
    nameservers: {search: [lab.local], addresses: [172.16.10.53]}
  eth1:
    match: {macaddress: "02:00:00:00:10:02"}
    set-name: eth1
    dhcp4: false
    addresses: [10.1.1.1/24]
    routes: []
    nameservers: {}
  range:
    match: {macaddress: "02:02:02:02:02:02"}
    set-name: range
    dhcp4: false
    routes: []
    addresses: [10.0.2.2/24]
"""

RESERVED = {"pass", "all", "IPsec", "OpenVPN"}


def fake_run_php(script, args=(), data=None):
    """Stands in for pfSense's get_pf_reserved()."""
    names = json.loads(data)
    return RESULT_MARKER + json.dumps([n for n in names if n in RESERVED])


@pytest.fixture
def config(tmp_path, monkeypatch):
    """Base-image shape: factory config with wan on vtnet0 (the pod NIC).
    The factory lan on em1 stays, to show stale assignments are dropped."""
    path = tmp_path / "config.xml"
    shutil.copy(FACTORY, path)
    monkeypatch.setattr(pfsense_config, "CONFIG_PATH", str(path))
    commits = []

    def fake_commit(self):
        commits.append(self.description)
        with open(self.path, "wb") as f:
            f.write(self.serialize())
        self._dirty = False

    monkeypatch.setattr(PfSenseConfig, "commit", fake_commit)
    with PfSenseConfig("setup") as cfg:
        cfg.set_text("interfaces/wan/if", "vtnet0")
        # The base image has only wan: drop the factory lan and everything
        # that refers to it (see test_factory_lan_is_retired for that case).
        for el in list(cfg.root.iter()):
            if el.tag == "lan" or (el.text or "").strip() == "lan":
                target = el if el.tag == "lan" else el.getparent()
                if target.getparent() is not None:
                    target.getparent().remove(target)
    commits.clear()
    return str(path), commits


@pytest.fixture(autouse=True)
def devices():
    with mock.patch(M + "net.get_interfaces_by_mac", return_value=MACS):
        with mock.patch(M + "run_php", side_effect=fake_run_php):
            yield


def render(netcfg):
    ns = parse_net_config_data(yaml.safe_load(netcfg))
    pfsense.Renderer().render_network_state(ns)


def read(path):
    return PfSenseConfig("read", path=path)


def iface(path, slug):
    el = read(path).find("interfaces/%s" % slug)
    if el is None:
        return None
    return {c.tag: (c.text or "") for c in el}


class TestChartShape:
    def test_interfaces(self, config):
        path, _ = config
        render(CHART)
        lan = iface(path, "lan")
        assert lan["if"] == "vtnet1"
        assert lan["descr"] == "DMZ_NET_1"
        assert (lan["ipaddr"], lan["subnet"]) == ("172.16.10.1", "24")
        assert "enable" in lan
        # factory track6 on lan is cloud-init-owned and cleared
        assert "ipaddrv6" not in lan and "track6-interface" not in lan
        opt1 = iface(path, "opt1")
        assert (opt1["if"], opt1["descr"], opt1["ipaddr"]) == (
            "vtnet2",
            "eth1",
            "10.1.1.1",
        )
        wan = iface(path, "wan")
        assert wan["if"] == "vtnet0"
        assert (wan["ipaddr"], wan["subnet"]) == ("10.0.2.2", "24")
        assert "descr" not in wan  # pfSense's default WAN description
        assert iface(path, "opt2") is None

    def test_gateways_routes_dns(self, config):
        path, _ = config
        render(CHART)
        cfg = read(path)
        items = cfg.findall("gateways/gateway_item")
        assert len(items) == 1
        gw = {c.tag: (c.text or "") for c in items[0]}
        assert gw["name"] == "GW_DMZ_NET_1"
        assert (gw["interface"], gw["gateway"]) == ("lan", "172.16.10.254")
        assert gw["ipprotocol"] == "inet"
        assert "nonlocalgateway" not in gw  # inside the lan subnet
        assert cfg.get_text("gateways/defaultgw4") == "GW_DMZ_NET_1"
        routes = cfg.findall("staticroutes/route")
        assert [
            (r.findtext("network"), r.findtext("gateway")) for r in routes
        ] == [("10.50.0.0/16", "GW_DMZ_NET_1")]
        assert [e.text for e in cfg.findall("system/dnsserver")] == [
            "172.16.10.53"
        ]

    def test_second_render_changes_nothing(self, config):
        path, commits = config
        render(CHART)
        assert commits == ["cloud-init: network config"]
        before = open(path, "rb").read()
        render(CHART)
        assert commits == ["cloud-init: network config"]
        assert open(path, "rb").read() == before

    def test_existing_default_named_assignment_keeps_its_slug(self, config):
        path, _ = config
        with PfSenseConfig("setup", path=path) as cfg:
            cfg.append("interfaces", "opt3", {"if": "vtnet2", "descr": "OPT3"})
        render(CHART)
        assert iface(path, "opt3")["descr"] == "eth1"
        assert iface(path, "opt1") is None

    def test_existing_custom_named_assignment_is_replaced(self, config):
        """A different chosen name on the same device is another interface
        (decision #12): the old one is removed and eth1 gets a new slug."""
        path, _ = config
        with PfSenseConfig("setup", path=path) as cfg:
            cfg.append("interfaces", "opt3", {"if": "vtnet2", "descr": "OLD"})
        render(CHART)
        assert iface(path, "opt3") is None
        assert iface(path, "opt4")["descr"] == "eth1"


class TestDevices:
    def test_vlan_lagg_bridge(self, config):
        path, _ = config
        render(
            """
version: 2
ethernets:
  eth0: {match: {macaddress: "02:00:00:00:10:01"}, set-name: TRUNK}
  eth1: {match: {macaddress: "02:00:00:00:10:02"}, set-name: M1}
  eth2: {match: {macaddress: "02:00:00:00:10:03"}, set-name: M2}
  eth3:
    match: {macaddress: "02:00:00:00:10:04"}
    set-name: SEG_A
    addresses: [192.168.50.1/24]
  range: {match: {macaddress: "02:02:02:02:02:02"}, set-name: range}
vlans:
  VLAN_20: {id: 20, link: TRUNK, addresses: [192.168.20.1/24]}
bonds:
  BOND_A:
    interfaces: [M1, M2]
    parameters: {mode: 802.3ad}
    addresses: [192.168.30.1/24]
bridges:
  BR_X: {interfaces: [SEG_A], addresses: [192.168.40.1/24]}
"""
        )
        cfg = read(path)
        vlan = cfg.find("vlans/vlan")
        assert (vlan.findtext("if"), vlan.findtext("tag")) == ("vtnet1", "20")
        assert vlan.findtext("vlanif") == "vtnet1.20"
        lagg = cfg.find("laggs/lagg")
        assert lagg.findtext("members") == "vtnet2,vtnet3"
        assert (lagg.findtext("laggif"), lagg.findtext("proto")) == (
            "lagg0",
            "lacp",
        )
        by_descr = {
            el.findtext("descr"): (el.tag, el.findtext("if"))
            for el in cfg.find("interfaces")
        }
        assert by_descr["TRUNK"][1] == "vtnet1"
        assert by_descr["VLAN_20"][1] == "vtnet1.20"
        assert by_descr["BOND_A"][1] == "lagg0"
        assert by_descr["BR_X"][1] == "bridge0"
        # LAGG members are not assigned themselves.
        assert "M1" not in by_descr and "M2" not in by_descr
        bridge = cfg.find("bridges/bridged")
        assert bridge.findtext("members") == by_descr["SEG_A"][0]
        assert bridge.findtext("bridgeif") == "bridge0"

    def test_ipv6_and_dhcp(self, config):
        path, _ = config
        render(
            """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: V6
    addresses: [172.16.1.1/24, "fd00:1::1/64"]
    routes: [{to: "::/0", via: "fd00:1::fe"}]
  eth1:
    match: {macaddress: "02:00:00:00:10:02"}
    set-name: D
    dhcp4: true
    dhcp6: true
"""
        )
        v6 = iface(path, "lan")
        assert (v6["ipaddrv6"], v6["subnetv6"]) == ("fd00:1::1", "64")
        d = iface(path, "opt1")
        assert (d["ipaddr"], d["ipaddrv6"]) == ("dhcp", "dhcp6")
        cfg = read(path)
        assert cfg.get_text("gateways/defaultgw6") == "GW_V6"
        gw = cfg.find("gateways/gateway_item")
        assert gw.findtext("ipprotocol") == "inet6"


class TestErrors:
    def test_problems_are_rendered_then_raised(self, config):
        path, commits = config
        with pytest.raises(pfsense.PfSenseRenderError) as e:
            render(
                """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: dmz-net
    addresses: [10.9.0.1/24]
  eth1: {match: {macaddress: "02:00:00:00:10:02"}, set-name: DMZNET}
  eth2: {match: {macaddress: "02:00:00:00:10:03"}, set-name: pass}
  eth3: {match: {macaddress: "02:aa:aa:aa:aa:aa"}, set-name: GHOST}
"""
            )
        message = str(e.value)
        assert "'dmz-net' contains characters" in message
        assert "'DMZNET' duplicates" in message
        assert "'pass' is a reserved" in message
        assert "No network device with MAC 02:aa:aa:aa:aa:aa" in message
        # Everything that could be written was committed first.
        assert commits == ["cloud-init: network config"]
        assert iface(path, "lan")["descr"] == "dmznet"
        assert iface(path, "lan")["ipaddr"] == "10.9.0.1"
        assert iface(path, "opt1")["descr"] == "OPT1"
        assert iface(path, "opt2")["descr"] == "OPT2"

    def test_slug_shadowing_name(self, config):
        path, _ = config
        with pytest.raises(pfsense.PfSenseRenderError, match="shadows"):
            render(
                """
version: 2
ethernets:
  eth0: {match: {macaddress: "02:00:00:00:10:01"}, set-name: inside}
  eth1: {match: {macaddress: "02:00:00:00:10:02"}, set-name: LAN}
"""
            )

    def test_unsupported_config(self, config):
        with pytest.raises(pfsense.PfSenseRenderError) as e:
            render(
                """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: TWO
    addresses: [10.0.0.1/24, 10.0.1.1/24]
  eth1: {match: {macaddress: "02:00:00:00:10:02"}, set-name: M1}
bonds:
  B: {interfaces: [M1], parameters: {mode: balance-alb}}
"""
            )
        assert "Only one IPv4 address" in str(e.value)
        assert "Unsupported bond mode 'balance-alb'" in str(e.value)

    def test_nonlocal_gateway(self, config):
        path, _ = config
        render(
            """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: A
    addresses: [10.0.0.1/24]
    routes: [{to: 10.99.0.0/16, via: 192.168.99.1, on-link: true}]
"""
        )
        gw = read(path).find("gateways/gateway_item")
        assert gw.find("nonlocalgateway") is not None


def test_gateway_name_limits():
    assert pfsense._gateway_name("A" * 40, 0) == "GW_" + "A" * 28
    assert len(pfsense._gateway_name("A" * 40, 3)) == 31
    assert pfsense._gateway_name("dmz-net", 1) == "GW_dmznet_1"


def test_available():
    with mock.patch(M + "util.is_PFSense", return_value=True):
        assert pfsense.available()
    with mock.patch(M + "util.is_PFSense", return_value=False):
        assert not pfsense.available()


# --- re-render scenarios: the same disk rendered again with a changed config

BASE = """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: DMZ
    addresses: [172.16.10.1/24]
    routes:
      - {to: 0.0.0.0/0, via: 172.16.10.254}
      - {to: 10.50.0.0/16, via: 172.16.10.254}
    nameservers: {addresses: [172.16.10.53]}
  eth1:
    match: {macaddress: "02:00:00:00:10:02"}
    set-name: eth1
    addresses: [10.1.1.1/24]
    nameservers: {addresses: [10.1.1.10]}
  eth2:
    match: {macaddress: "02:00:00:00:10:03"}
    set-name: INSIDE
    addresses: [10.2.2.1/24]
  range:
    match: {macaddress: "02:02:02:02:02:02"}
    set-name: range
    addresses: [10.0.2.2/24]
"""


def ansible_style_config(path):
    """What Ansible adds at build: firewall rules, NAT, DHCP server."""
    with PfSenseConfig("ansible", path=path) as cfg:
        for slug in ("lan", "opt1", "opt2"):
            cfg.append(
                "filter", "rule", {"interface": slug, "descr": "allow " + slug}
            )
            cfg.append(
                "dhcpd",
                slug,
                {"enable": "", "range": {"from": "x", "to": "y"}},
            )
        cfg.append(
            "filter", "rule", {"interface": "lan,opt2", "descr": "floating"}
        )
        cfg.append(
            "nat", "rule", {"interface": "opt2", "descr": "port forward"}
        )
        cfg.append(
            "nat/outbound", "rule", {"interface": "opt2", "descr": "outbound"}
        )


def slugs(path):
    return {
        el.tag: (
            el.findtext("descr"),
            el.findtext("if"),
            el.findtext("ipaddr"),
        )
        for el in read(path).find("interfaces")
    }


def rules(path):
    return sorted(
        (r.findtext("interface"), r.findtext("descr"))
        for r in read(path).findall("filter/rule")
    )


class TestReRender:
    def test_identical_config_changes_nothing(self, config):
        path, commits = config
        render(BASE)
        ansible_style_config(path)
        before = open(path, "rb").read()
        commits.clear()
        render(BASE)
        assert commits == []
        assert open(path, "rb").read() == before

    def test_ip_change_keeps_slug_gateway_name_and_rules(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        render(
            BASE.replace("172.16.10.1/24", "172.16.20.1/24").replace(
                "172.16.10.254", "172.16.20.254"
            )
        )
        assert slugs(path)["lan"] == ("DMZ", "vtnet1", "172.16.20.1")
        gws = read(path).findall("gateways/gateway_item")
        assert [(g.findtext("name"), g.findtext("gateway")) for g in gws] == [
            ("GW_DMZ", "172.16.20.254")
        ]
        assert ("lan", "allow lan") in rules(path)

    def test_interface_added_gets_next_slug(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        render(
            BASE
            + """  eth3:
    match: {macaddress: "02:00:00:00:10:04"}
    set-name: NEWNET
    addresses: [10.3.3.1/24]
"""
        )
        assert slugs(path)["opt3"] == ("NEWNET", "vtnet4", "10.3.3.1")
        assert not [r for r in rules(path) if r[0] == "opt3"]

    def test_interface_removed_is_cleaned_up_like_pfsense(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        render(
            BASE.split("  eth2:")[0] + "  range:" + BASE.split("  range:")[1]
        )
        cfg = read(path)
        assert "opt2" not in slugs(path)
        # pfSense's own delete: single-interface rules and DHCP go,
        # port forwards lose their interface...
        assert ("opt2", "allow opt2") not in rules(path)
        assert cfg.find("dhcpd/opt2") is None
        pf = [
            r
            for r in cfg.findall("nat/rule")
            if r.findtext("descr") == "port forward"
        ]
        assert pf[0].find("interface") is None
        # ...while other references stay, inert, and never reattach.
        assert ("lan,opt2", "floating") in rules(path)
        assert (
            cfg.findall("nat/outbound/rule")[0].findtext("interface") == "opt2"
        )
        # The other interfaces are untouched.
        assert ("lan", "allow lan") in rules(path)
        assert ("opt1", "allow opt1") in rules(path)

    def test_removed_slug_is_never_reused(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        render(
            BASE.split("  eth2:")[0] + "  range:" + BASE.split("  range:")[1]
        )
        render(
            BASE.split("  eth2:")[0]
            + """  eth3:
    match: {macaddress: "02:00:00:00:10:04"}
    set-name: LATER
    addresses: [10.4.4.1/24]
  range:"""
            + BASE.split("  range:")[1]
        )
        assert slugs(path)["opt3"][0] == "LATER"
        assert "opt2" not in slugs(path)

    def test_named_interface_renamed_is_remove_plus_add(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        render(BASE.replace("set-name: INSIDE", "set-name: INSIDE2"))
        assert "opt2" not in slugs(path)
        assert slugs(path)["opt3"] == ("INSIDE2", "vtnet3", "10.2.2.1")
        assert ("opt2", "allow opt2") not in rules(path)

    def test_naming_an_unnamed_interface_keeps_its_slug(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        render(BASE.replace("set-name: eth1", "set-name: CORP"))
        assert slugs(path)["opt1"] == ("CORP", "vtnet2", "10.1.1.1")
        assert ("opt1", "allow opt1") in rules(path)

    def test_named_reorder_follows_the_name(self, config):
        path, _ = config
        render(BASE)
        swapped = (
            BASE.replace('"02:00:00:00:10:01"', "MAC_A")
            .replace('"02:00:00:00:10:03"', '"02:00:00:00:10:01"')
            .replace("MAC_A", '"02:00:00:00:10:03"')
        )
        render(swapped)
        assert slugs(path)["lan"] == ("DMZ", "vtnet3", "172.16.10.1")
        assert slugs(path)["opt2"] == ("INSIDE", "vtnet1", "10.2.2.1")

    def test_unnamed_reorder_swaps_properties(self, config):
        path, _ = config
        two = """
version: 2
ethernets:
  eth0:
    match: {macaddress: "02:00:00:00:10:01"}
    set-name: eth0
    addresses: [10.0.1.1/24]
  eth1:
    match: {macaddress: "02:00:00:00:10:02"}
    set-name: eth1
    addresses: [10.0.2.1/24]
"""
        render(two)
        render(
            two.replace("10.0.1.1", "TMP")
            .replace("10.0.2.1", "10.0.1.1")
            .replace("TMP", "10.0.2.1")
        )
        assert slugs(path)["lan"] == ("eth0", "vtnet1", "10.0.2.1")
        assert slugs(path)["opt1"] == ("eth1", "vtnet2", "10.0.1.1")

    def test_blocked_removal_keeps_rules_and_errors(self, config):
        path, _ = config
        render(BASE)
        ansible_style_config(path)
        with PfSenseConfig("group", path=path) as cfg:
            cfg.append(
                "ifgroups",
                "ifgroupentry",
                {"ifname": "SERVERS", "members": "opt1 opt2"},
            )
        with pytest.raises(
            pfsense.PfSenseRenderError, match="interface group"
        ):
            render(
                BASE.split("  eth2:")[0]
                + "  range:"
                + BASE.split("  range:")[1]
            )
        assert "opt2" not in slugs(path)
        assert ("opt2", "allow opt2") in rules(path)

    def test_name_clash_with_ansible_alias_warns_only(self, config, caplog):
        path, _ = config
        render(BASE)
        with PfSenseConfig("alias", path=path) as cfg:
            cfg.append("aliases", "alias", {"name": "dmz", "type": "host"})
        render(BASE)
        assert slugs(path)["lan"][0] == "DMZ"
        assert "also used by alias" in caplog.text


class TestDefaultGatewayAndDns:
    def test_default_gateway_moves_and_old_routes_go(self, config):
        path, _ = config
        render(BASE)
        moved = BASE.replace(
            "    routes:\n"
            "      - {to: 0.0.0.0/0, via: 172.16.10.254}\n"
            "      - {to: 10.50.0.0/16, via: 172.16.10.254}\n",
            "",
        ).replace(
            "    addresses: [10.1.1.1/24]\n",
            "    addresses: [10.1.1.1/24]\n"
            "    routes: [{to: 0.0.0.0/0, via: 10.1.1.254}]\n",
        )
        render(moved)
        cfg = read(path)
        assert [
            g.findtext("name") for g in cfg.findall("gateways/gateway_item")
        ] == ["GW_eth1"]
        assert cfg.get_text("gateways/defaultgw4") == "GW_eth1"
        assert cfg.findall("staticroutes/route") == []

    def test_vpn_assignment_and_routes_survive_re_render(self, config):
        """Ansible's IPsec VTI: an ipsecN assignment and static routes through
        its dynamic gateway are VPN config, not cloud-init's."""
        path, commits = config
        render(BASE)
        with PfSenseConfig("ansible vti", path=path) as cfg:
            cfg.append(
                "interfaces",
                "opt9",
                {"if": "ipsec1", "descr": "S2S", "enable": ""},
            )
            cfg.append(
                "staticroutes",
                "route",
                {"network": "10.99.0.0/16", "gateway": "S2S_VTIV4"},
            )
        before = open(path, "rb").read()
        commits.clear()
        render(BASE)
        assert commits == []
        assert open(path, "rb").read() == before
        render(BASE.replace("10.50.0.0/16", "10.51.0.0/16"))
        cfg = read(path)
        assert cfg.get_text("interfaces/opt9/if") == "ipsec1"
        assert sorted(
            (r.findtext("network"), r.findtext("gateway"))
            for r in cfg.findall("staticroutes/route")
        ) == [("10.51.0.0/16", "GW_DMZ"), ("10.99.0.0/16", "S2S_VTIV4")]

    def test_no_default_route_means_none_not_automatic(self, config):
        path, _ = config
        render(
            BASE.replace("      - {to: 0.0.0.0/0, via: 172.16.10.254}\n", "")
        )
        assert read(path).get_text("gateways/defaultgw4") == "-"

    def test_dhcp_leaves_default_automatic(self, config):
        path, _ = config
        render(
            """
version: 2
ethernets:
  eth0: {match: {macaddress: "02:00:00:00:10:01"}, set-name: UP, dhcp4: true}
"""
        )
        assert read(path).get_text("gateways/defaultgw4") == ""

    def test_dns_comes_from_the_default_route_interface(self, config):
        path, _ = config
        with PfSenseConfig("ansible dns", path=path) as cfg:
            cfg.set_text("system/dns1gw", "SOMEGW")
            cfg.append("system", "dnsserver", "192.0.2.99")
        render(BASE)
        cfg = read(path)
        # DMZ carries the default route; eth1's internal server is not used.
        assert [e.text for e in cfg.findall("system/dnsserver")] == [
            "172.16.10.53"
        ]
        assert cfg.find("system/dns1gw") is None

    def test_dns_falls_back_to_all_without_default_route(self, config):
        path, _ = config
        render(
            BASE.replace("      - {to: 0.0.0.0/0, via: 172.16.10.254}\n", "")
        )
        assert [e.text for e in read(path).findall("system/dnsserver")] == [
            "172.16.10.53",
            "10.1.1.10",
        ]


def test_factory_lan_is_retired(tmp_path, monkeypatch):
    """pfSense's factory config has lan on a NIC that doesn't exist here;
    it is removed like any other interface, and lan isn't reused."""
    path = tmp_path / "config.xml"
    shutil.copy(FACTORY, path)
    monkeypatch.setattr(pfsense_config, "CONFIG_PATH", str(path))
    monkeypatch.setattr(
        PfSenseConfig,
        "commit",
        lambda self: open(self.path, "wb").write(self.serialize()),
    )
    with PfSenseConfig("setup") as cfg:
        cfg.set_text("interfaces/wan/if", "vtnet0")
    render(CHART)
    assert slugs(str(path))["opt1"][0] == "DMZ_NET_1"
    assert "lan" not in slugs(str(path))


# --- overlays: configuration management's, never cloud-init's

# Slugs from rendering BASE: DMZ=lan, eth1=opt1, INSIDE=opt2, range=wan.
NO_INSIDE = BASE.split("  eth2:")[0] + "  range:" + BASE.split("  range:")[1]


def _gre(cfg):
    cfg.append(
        "interfaces", "opt9", {"if": "gre0", "descr": "GRE", "enable": ""}
    )
    cfg.append(
        "gres",
        "gre",
        {"if": "opt1", "greif": "gre0", "remote-addr": "198.51.100.2"},
    )
    cfg.append(
        "staticroutes",
        "route",
        {"network": "10.70.0.0/16", "gateway": "GRE_TUNNELV4"},
    )


def _gif(cfg):
    cfg.append(
        "interfaces", "opt9", {"if": "gif0", "descr": "SIXIN4", "enable": ""}
    )
    cfg.append(
        "gifs",
        "gif",
        {"if": "opt1", "gifif": "gif0", "remote-addr": "198.51.100.3"},
    )


def _wireguard(cfg):
    cfg.append(
        "interfaces", "opt9", {"if": "tun_wg0", "descr": "WG", "enable": ""}
    )
    cfg.append(
        "gateways",
        "gateway_item",
        {"interface": "opt9", "gateway": "10.9.9.2", "name": "WG_GW"},
    )
    cfg.append(
        "staticroutes",
        "route",
        {"network": "10.80.0.0/16", "gateway": "WG_GW"},
    )


def _openvpn(cfg):
    cfg.append(
        "interfaces", "opt9", {"if": "ovpns1", "descr": "OVPN", "enable": ""}
    )
    cfg.append(
        "staticroutes",
        "route",
        {"network": "10.90.0.0/16", "gateway": "OVPN_VPNV4"},
    )


def _vti(cfg):
    cfg.append(
        "interfaces", "opt9", {"if": "ipsec1", "descr": "S2S", "enable": ""}
    )
    cfg.append(
        "staticroutes",
        "route",
        {"network": "10.99.0.0/16", "gateway": "S2S_VTIV4"},
    )


def _tap_bridge(cfg):
    _openvpn(cfg)
    cfg.append(
        "bridges",
        "bridged",
        {"members": "opt1,opt9", "descr": "TAPBR", "bridgeif": "bridge0"},
    )


def _tap_bridge_assigned(cfg):
    _tap_bridge(cfg)
    cfg.append(
        "interfaces",
        "opt10",
        {"if": "bridge0", "descr": "TAPBR", "enable": ""},
    )


def _policy_group_vip(cfg):
    cfg.append(
        "filter",
        "rule",
        {"interface": "opt1", "gateway": "S2S_VTIV4", "descr": "pbr"},
    )
    cfg.append(
        "gateways",
        "gateway_group",
        {"name": "FAILOVER", "item": "GW_DMZ|1|address"},
    )
    cfg.append(
        "virtualip",
        "vip",
        {"mode": "ipalias", "interface": "lan", "subnet": "172.16.10.5"},
    )


OVERLAYS = {
    "gre": _gre,
    "gif": _gif,
    "wireguard": _wireguard,
    "openvpn": _openvpn,
    "vti": _vti,
    "tap-bridge": _tap_bridge,
    "tap-bridge-assigned": _tap_bridge_assigned,
    "policy-group-vip": _policy_group_vip,
}

OVERLAY_PATHS = (
    "interfaces/opt9",
    "interfaces/opt10",
    "gres",
    "gifs",
    "bridges",
    "virtualip",
    "gateways/gateway_group",
)


def overlay_state(path):
    """Everything an overlay case adds, serialized for comparison."""
    from lxml import etree

    cfg = read(path)
    out = {
        p: [etree.tostring(e) for e in cfg.findall(p)] for p in OVERLAY_PATHS
    }
    out["wg_gw"] = [
        etree.tostring(e)
        for e in cfg.findall("gateways/gateway_item")
        if e.findtext("interface") == "opt9"
    ]
    out["routes"] = sorted(
        (r.findtext("network"), r.findtext("gateway"))
        for r in cfg.findall("staticroutes/route")
        if r.findtext("descr") != "cloud-init"
    )
    out["pbr"] = [
        r.findtext("gateway")
        for r in cfg.findall("filter/rule")
        if r.findtext("descr") == "pbr"
    ]
    return out


class TestOverlays:
    @pytest.mark.parametrize("case", sorted(OVERLAYS))
    def test_overlay_survives_re_render(self, config, case):
        path, commits = config
        render(BASE)
        with PfSenseConfig("ansible " + case, path=path) as cfg:
            OVERLAYS[case](cfg)
        before = open(path, "rb").read()
        state = overlay_state(path)
        commits.clear()
        render(BASE)
        assert commits == []
        assert open(path, "rb").read() == before
        # An underlay address change leaves every overlay alone, too.
        render(BASE.replace("10.1.1.1/24", "10.1.1.2/24"))
        assert overlay_state(path) == state
        assert iface(path, "opt1")["ipaddr"] == "10.1.1.2"

    @pytest.mark.parametrize(
        "default, setup",
        [
            ("S2S_VTIV4", _vti),
            ("WG_GW", _wireguard),
            ("FAILOVER", _policy_group_vip),
        ],
    )
    def test_overlay_default_gateway_is_kept(self, config, default, setup):
        path, commits = config
        render(BASE)
        with PfSenseConfig("ansible default", path=path) as cfg:
            setup(cfg)
            cfg.set_text("gateways/defaultgw4", default)
        commits.clear()
        render(BASE)
        assert commits == []
        assert read(path).get_text("gateways/defaultgw4") == default

    @pytest.mark.parametrize("current", ["-", "", "GW_DMZ"])
    def test_default_gateway_not_set_elsewhere_follows_config(
        self, config, current
    ):
        path, _ = config
        render(BASE)
        with PfSenseConfig("reset", path=path) as cfg:
            cfg.set_text("gateways/defaultgw4", current)
        render(BASE)
        assert read(path).get_text("gateways/defaultgw4") == "GW_DMZ"

    def test_overlay_default_falls_back_when_an_interface_is_removed(
        self, config, caplog
    ):
        path, _ = config
        render(BASE)
        with PfSenseConfig("ansible default", path=path) as cfg:
            _policy_group_vip(cfg)
            cfg.set_text("gateways/defaultgw4", "FAILOVER")
        render(NO_INSIDE)
        assert read(path).get_text("gateways/defaultgw4") == "GW_DMZ"
        assert "may depend on" in caplog.text

    def test_lab_bridge_keeps_an_overlay_member(self, config):
        path, _ = config
        bridged = (
            BASE
            + "bridges:\n"
            + "  BR_X: {interfaces: [INSIDE], addresses: [192.168.40.1/24]}\n"
        )
        render(bridged)
        with PfSenseConfig("ansible tap", path=path) as cfg:
            _openvpn(cfg)
            br = cfg.find("bridges/bridged")
            assert br is not None
            cfg.set_child_text(br, "members", br.findtext("members") + ",opt9")
        render(bridged)
        assert read(path).get_text("bridges/bridged/members") == "opt2,opt9"

    def test_configuration_management_vlan_is_removed(self, config):
        """VLANs are underlay: only the network config's are kept."""
        path, _ = config
        render(BASE)
        with PfSenseConfig("ansible vlan", path=path) as cfg:
            cfg.append(
                "vlans",
                "vlan",
                {"if": "vtnet2", "tag": "30", "vlanif": "vtnet2.30"},
            )
            cfg.append(
                "interfaces",
                "opt9",
                {"if": "vtnet2.30", "descr": "V30", "enable": ""},
            )
        render(BASE)
        cfg = read(path)
        assert cfg.find("interfaces/opt9") is None
        assert cfg.findall("vlans/vlan") == []

    def test_vpn_left_inert_when_its_underlay_is_removed(self, config):
        """No cascade: pfSense skips an IPsec phase 1 or OpenVPN instance on
        a missing interface, and never prompts for overlay assignments."""
        path, _ = config
        render(BASE)
        with PfSenseConfig("ansible vpn", path=path) as cfg:
            _vti(cfg)
            cfg.append("ipsec", "phase1", {"ikeid": "1", "interface": "opt2"})
            cfg.append(
                "openvpn",
                "openvpn-server",
                {"vpnid": "1", "interface": "opt2"},
            )
        render(NO_INSIDE)
        cfg = read(path)
        assert "opt2" not in slugs(path)
        assert cfg.get_text("ipsec/phase1/interface") == "opt2"
        assert cfg.get_text("openvpn/openvpn-server/interface") == "opt2"
        assert cfg.get_text("interfaces/opt9/if") == "ipsec1"
        assert ("10.99.0.0/16", "S2S_VTIV4") in [
            (r.findtext("network"), r.findtext("gateway"))
            for r in cfg.findall("staticroutes/route")
        ]
