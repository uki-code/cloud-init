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

    def test_existing_assignment_keeps_its_slug(self, config):
        path, _ = config
        with PfSenseConfig("setup", path=path) as cfg:
            cfg.append("interfaces", "opt3", {"if": "vtnet2", "descr": "OLD"})
        render(CHART)
        assert iface(path, "opt3")["descr"] == "eth1"
        assert iface(path, "opt1") is None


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
