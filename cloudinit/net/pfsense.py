# This file is part of cloud-init. See LICENSE file for license information.
"""Render cloud-init network config into pfSense's config.xml.

pfSense doesn't use rc.conf for networking: interfaces, VLANs, LAGGs, bridges,
gateways, static routes and DNS servers all live in /cf/conf/config.xml, and
pfSense configures the system from that file while it boots. This renderer
runs in cloud-init's local stage, before pfSense reads config.xml, so the
rendered config is simply what pfSense boots with; nothing is reloaded.

Mapping:

- Interfaces are never renamed. ``<if>`` is the OS device (``vtnetN``) found
  by MAC address, and the network config's interface name (netplan
  ``set-name``) becomes ``<descr>``, verbatim. That name is what pfSense's
  GUI shows and what tools such as pfsensible match on.
- Slugs follow pfSense: a device already assigned in config.xml keeps its
  slug (the factory ``wan`` on the first NIC keeps ``wan`` and its default
  description); other interfaces take ``lan`` and then the lowest free
  ``optN``, in network-config order. Assignments of devices that aren't in
  the network config are dropped (``wan`` is always kept).
- Bonds become LAGGs, VLANs become VLAN devices and bridges become bridges;
  each is then assigned like any other interface.
- Routes become gateways plus static routes; a default route becomes the
  default gateway. DNS servers are added to ``system/dnsserver``.

Only fields cloud-init owns are written, so rendering the same config twice
changes nothing. Problems (unsupported config, names pfSense would reject)
don't stop the render: everything that can be written is committed, then
:class:`PfSenseRenderError` is raised so ``cloud-init status`` reports an
error and the build fails loudly instead of booting a half-configured box.
"""

import ipaddress
import json
import logging
import re
from typing import Dict, List, Optional, Set

from cloudinit import net, util
from cloudinit.distros.pfsense_config import (
    RESULT_MARKER,
    PfSenseConfig,
    php_result,
    run_php,
)
from cloudinit.net import renderer
from cloudinit.net.network_state import NetworkState

LOG = logging.getLogger(__name__)

# netplan/cloud-init bond modes -> pfSense LAGG protocols.
LAGG_PROTOCOLS = {
    "active-backup": "failover",
    "802.3ad": "lacp",
    "balance-rr": "roundrobin",
    "balance-xor": "loadbalance",
}

# Interface elements cloud-init owns on an assigned interface.
OWNED_ADDRESS_FIELDS = (
    "ipaddr",
    "subnet",
    "ipaddrv6",
    "subnetv6",
    "track6-interface",
    "track6-prefix-id",
)

# Device names cloud-init never drops an assignment for: these are created
# by pfSense services later in boot, not by network config.
_UNMANAGED_DEVICE = re.compile(
    r"^(ovpn|ipsec|gif|gre|wg|tun|tap|ppp|pppoe|l2tp|enc|lo|pfsync)"
)

# Ask pfSense itself which interface names are reserved, the same check its
# GUI makes (interfaces.php), so the keyword list is never copied here.
_RESERVED_PHP = (
    """<?php
require_once("/etc/inc/config.inc");
require_once("/etc/inc/pfsense-utils.inc");
$names = json_decode(stream_get_contents(STDIN), true);
$reserved = array();
foreach ($names as $name) {
    if (get_pf_reserved($name, false)) {
        $reserved[] = $name;
    }
}
echo "%s" . json_encode($reserved) . "\\n";
"""
    % RESULT_MARKER
)


class PfSenseRenderError(Exception):
    """The network config was rendered, but with problems."""


def available(target=None) -> bool:
    return util.is_PFSense()


def _bad_chars_removed(name: str) -> str:
    """pfSense's remove_bad_chars() (interfaces.php)."""
    return re.sub(r"[^A-Za-z0-9_]", "", name)


def _gateway_name(descr: str, index: int) -> str:
    """A name that passes pfSense's is_validaliasname(): fewer than 32
    characters from [A-Za-z0-9_]; the GW_ prefix keeps it from being all
    digits, all underscores, a protocol name or a service name."""
    suffix = "" if index == 0 else "_%d" % index
    base = "GW_" + _bad_chars_removed(descr)
    return base[: 31 - len(suffix)] + suffix


class Renderer(renderer.Renderer):
    def __init__(self, config=None):
        config = config or {}
        # Overridable for tests; defaults to pfSense's config.xml.
        self.config_path = config.get("config_path")

    def render_network_state(
        self,
        network_state: NetworkState,
        templates: Optional[dict] = None,
        target=None,
    ) -> None:
        devices_by_mac = net.get_interfaces_by_mac()
        with PfSenseConfig(
            "cloud-init: network config", path=self.config_path
        ) as cfg:
            render = _Render(cfg, network_state, devices_by_mac)
            render.run()
        if render.errors:
            raise PfSenseRenderError(
                "pfSense network config rendered with errors: "
                + "; ".join(render.errors)
            )


class _Render:
    """One render of a NetworkState into an open PfSenseConfig."""

    def __init__(self, cfg: PfSenseConfig, ns: NetworkState, devices_by_mac):
        self.cfg = cfg
        self.ns = ns
        self.devices_by_mac = {
            str(k).lower(): v for k, v in devices_by_mac.items()
        }
        self.errors: List[str] = []
        self.ifaces = list(ns.iter_interfaces())
        # name -> OS device, for every interface we configure
        self.device_of: Dict[str, str] = {}
        # name -> slug, for every interface we assign
        self.slug_of: Dict[str, str] = {}

    def error(self, msg, *args):
        text = msg % args if args else msg
        LOG.error(text)
        self.errors.append(text)

    # -- orchestration ------------------------------------------------------

    def run(self):
        bond_members = {
            i["name"]: i["bond-master"]
            for i in self.ifaces
            if i.get("type") == "bond" and i.get("bond-master")
        }
        physical = [
            i
            for i in self.ifaces
            if i.get("type") == "physical" and i["name"] not in bond_members
        ]
        members = [
            i
            for i in self.ifaces
            if i.get("type") == "physical" and i["name"] in bond_members
        ]
        bonds = [
            i
            for i in self.ifaces
            if i.get("type") == "bond" and not i.get("bond-master")
        ]
        vlans = [i for i in self.ifaces if i.get("type") == "vlan"]
        bridges = [i for i in self.ifaces if i.get("type") == "bridge"]
        physical_names = {
            i["name"] for i in self.ifaces if i.get("type") == "physical"
        }
        for i in self.ifaces:
            if i["name"] in physical_names and i.get("type") != "physical":
                # network_state also records bond/bridge ports under their
                # own names; the physical NIC entry is the one we use.
                continue
            if i.get("type") not in ("physical", "bond", "vlan", "bridge"):
                self.error(
                    "Unsupported interface type %s for %s",
                    i.get("type"),
                    i["name"],
                )

        # Resolve devices first, so stale assignments can be dropped
        # before free slugs are chosen.
        for iface in physical + members:
            self._resolve_physical(iface)
        for bond in bonds:
            self._render_lagg(bond, bond_members)
        for vlan in vlans:
            self._render_vlan(vlan)
        for bridge in bridges:
            self._reserve_bridge(bridge)

        assign = [
            i
            for i in physical + bonds + vlans + bridges
            if i["name"] in self.device_of
        ]
        self._drop_stale_assignments(
            {self.device_of[i["name"]] for i in assign}
        )
        for iface in assign:
            self._assign(iface)
        for bridge in bridges:
            self._render_bridge_members(bridge)

        self._check_names()
        self._render_routes()
        self._render_dns()

    # -- devices ------------------------------------------------------------

    def _resolve_physical(self, iface):
        mac = (iface.get("mac_address") or "").lower()
        device = self.devices_by_mac.get(mac)
        if not device:
            self.error(
                "No network device with MAC %s for interface %s",
                mac or "(none)",
                iface["name"],
            )
            return
        self.device_of[iface["name"]] = device

    def _next_device(self, path: str, field: str, prefix: str) -> str:
        used = {
            el.findtext(field)
            for el in self.cfg.findall(path)
            if el is not None
        }
        n = 0
        while "%s%d" % (prefix, n) in used:
            n += 1
        return "%s%d" % (prefix, n)

    def _render_lagg(self, bond, bond_members):
        name = bond["name"]
        mode = bond.get("bond-mode") or (bond.get("params") or {}).get(
            "bond-mode"
        )
        proto = LAGG_PROTOCOLS.get(str(mode))
        if not proto:
            self.error("Unsupported bond mode %r for %s", mode, name)
            return
        devices = sorted(
            self.device_of[m]
            for m, master in bond_members.items()
            if master == name and m in self.device_of
        )
        if not devices:
            self.error("Bond %s has no usable member devices", name)
            return
        lagg = None
        for el in self.cfg.findall("laggs/lagg"):
            if (
                el.findtext("descr") == name
                or sorted((el.findtext("members") or "").split(",")) == devices
            ):
                lagg = el
                break
        if lagg is None:
            laggif = self._next_device("laggs/lagg", "laggif", "lagg")
            lagg = self.cfg.append(
                "laggs",
                "lagg",
                {
                    "members": ",".join(devices),
                    "descr": name,
                    "laggif": laggif,
                    "proto": proto,
                },
            )
        else:
            self.cfg.set_child_text(lagg, "members", ",".join(devices))
            self.cfg.set_child_text(lagg, "descr", name)
            self.cfg.set_child_text(lagg, "proto", proto)
        self.device_of[name] = lagg.findtext("laggif")

    def _render_vlan(self, vlan):
        name = vlan["name"]
        parent = vlan.get("vlan-raw-device")
        tag = str(vlan.get("vlan_id") or "")
        parent_device = self.device_of.get(parent)
        if not parent_device or not tag:
            self.error(
                "VLAN %s needs a known parent device and a VLAN id", name
            )
            return
        vlanif = "%s.%s" % (parent_device, tag)
        el = None
        for candidate in self.cfg.findall("vlans/vlan"):
            if candidate.findtext("vlanif") == vlanif:
                el = candidate
                break
        if el is None:
            self.cfg.append(
                "vlans",
                "vlan",
                {
                    "if": parent_device,
                    "tag": tag,
                    "pcp": "",
                    "descr": name,
                    "vlanif": vlanif,
                },
            )
        else:
            self.cfg.set_child_text(el, "descr", name)
        self.device_of[name] = vlanif

    def _reserve_bridge(self, bridge):
        name = bridge["name"]
        for el in self.cfg.findall("bridges/bridged"):
            if el.findtext("descr") == name:
                self.device_of[name] = el.findtext("bridgeif")
                return
        self.device_of[name] = self._next_device(
            "bridges/bridged", "bridgeif", "bridge"
        )

    def _render_bridge_members(self, bridge):
        name = bridge["name"]
        ports = bridge.get("bridge_ports") or []
        slugs = []
        for port in ports:
            slug = self.slug_of.get(port)
            if not slug:
                self.error(
                    "Bridge %s member %s is not an assigned interface",
                    name,
                    port,
                )
                continue
            slugs.append(slug)
        bridgeif = self.device_of.get(name)
        if not slugs or not bridgeif:
            return
        el = None
        for candidate in self.cfg.findall("bridges/bridged"):
            if candidate.findtext("bridgeif") == bridgeif:
                el = candidate
                break
        if el is None:
            self.cfg.append(
                "bridges",
                "bridged",
                {
                    "members": ",".join(slugs),
                    "descr": name,
                    "bridgeif": bridgeif,
                },
            )
        else:
            self.cfg.set_child_text(el, "members", ",".join(slugs))
            self.cfg.set_child_text(el, "descr", name)

    # -- interface assignment ----------------------------------------------

    def _drop_stale_assignments(self, wanted_devices: Set[str]):
        interfaces = self.cfg.find("interfaces")
        if interfaces is None:
            return
        for el in list(interfaces):
            device = el.findtext("if") or ""
            if el.tag == "wan" or device in wanted_devices:
                continue
            if _UNMANAGED_DEVICE.match(device):
                continue
            LOG.info(
                "Dropping assignment %s (%s): device not in network config",
                el.tag,
                device or "(none)",
            )
            self.cfg.remove(el)

    def _free_slug(self) -> str:
        interfaces = self.cfg.ensure("interfaces")
        if interfaces.find("lan") is None:
            return "lan"
        n = 1
        while interfaces.find("opt%d" % n) is not None:
            n += 1
        return "opt%d" % n

    def _assign(self, iface):
        name = iface["name"]
        device = self.device_of[name]
        interfaces = self.cfg.ensure("interfaces")
        el = None
        for candidate in interfaces:
            if candidate.findtext("if") == device:
                el = candidate
                break
        if el is None:
            el = self.cfg.append(interfaces, self._free_slug(), {})
        slug = el.tag
        self.slug_of[name] = slug
        LOG.info("Assigning %s (%s) as %s", name, device, slug)

        self.cfg.set_child_text(el, "enable", "")
        self.cfg.set_child_text(el, "if", device)
        # The first NIC keeps pfSense's default WAN description.
        if slug != "wan":
            self.cfg.set_child_text(el, "descr", name)
        mtu = iface.get("mtu")
        if mtu:
            self.cfg.set_child_text(el, "mtu", str(mtu))
        self._render_addresses(el, iface)

    def _render_addresses(self, el, iface):
        name = iface["name"]
        v4: Dict[str, str] = {}
        v6: Dict[str, str] = {}
        for subnet in iface.get("subnets") or []:
            stype = subnet.get("type")
            if stype in ("dhcp", "dhcp4"):
                v4 = {"ipaddr": "dhcp"}
            elif stype == "dhcp6":
                v6 = {"ipaddrv6": "dhcp6"}
            elif stype in ("static", "static6"):
                try:
                    addr = ipaddress.ip_interface(
                        "%s/%s"
                        % (
                            subnet["address"],
                            subnet.get("prefix") or subnet.get("netmask"),
                        )
                    )
                except (KeyError, TypeError, ValueError):
                    self.error("Invalid address %r on %s", subnet, name)
                    continue
                target = v4 if addr.version == 4 else v6
                if target:
                    self.error(
                        "Only one IPv%d address per interface is supported"
                        " (%s on %s)",
                        addr.version,
                        addr,
                        name,
                    )
                    continue
                if addr.version == 4:
                    target["ipaddr"] = str(addr.ip)
                    target["subnet"] = str(addr.network.prefixlen)
                else:
                    target["ipaddrv6"] = str(addr.ip)
                    target["subnetv6"] = str(addr.network.prefixlen)
            elif stype in ("manual", None):
                continue
            else:
                self.error("Unsupported subnet type %s on %s", stype, name)
        wanted = {**v4, **v6}
        for field in OWNED_ADDRESS_FIELDS:
            if field in wanted:
                self.cfg.set_child_text(el, field, wanted[field])
            else:
                self.cfg.remove_child(el, field)

    # -- names (decision 3g) -----------------------------------------------

    def _check_names(self):
        interfaces = self.cfg.find("interfaces")
        if interfaces is None:
            return
        entries = [(el, el.findtext("descr")) for el in interfaces]
        ours = {slug for slug in self.slug_of.values()}
        reserved = self._reserved([d for el, d in entries if d])
        taken: Dict[str, str] = {}
        others = {
            (el.findtext("name") or "").lower()
            for el in self.cfg.findall("aliases/alias")
        } | {
            (el.findtext("ifname") or "").lower()
            for el in self.cfg.findall("ifgroups/ifgroupentry")
        }
        slugs = {el.tag.lower() for el in interfaces}
        for el, descr in entries:
            if not descr or el.tag not in ours:
                if descr:
                    taken[descr.lower()] = el.tag
                continue
            problem = None
            if _bad_chars_removed(descr) != descr:
                problem = "contains characters other than A-Z, a-z, 0-9, _"
            elif descr.isdigit():
                problem = "is only digits"
            elif descr.startswith("pkg_"):
                problem = "starts with pkg_"
            elif descr in reserved:
                problem = "is a reserved pfSense/pf keyword"
            elif descr.lower() in taken:
                problem = (
                    "duplicates %s (pfSense names are case-insensitive)"
                    % (taken[descr.lower()])
                )
            elif descr.lower() in others:
                problem = "clashes with an alias or interface group"
            elif descr.lower() in slugs and descr.lower() != el.tag:
                problem = "shadows the interface slug %s" % descr.lower()
            if problem:
                fallback = _bad_chars_removed(descr)
                if (
                    not fallback
                    or fallback.isdigit()
                    or fallback.startswith("pkg_")
                    or fallback.lower() in taken
                    or fallback in reserved
                ):
                    fallback = el.tag.upper()
                self.error(
                    "Interface name %r %s; using %r for %s instead",
                    descr,
                    problem,
                    fallback,
                    el.tag,
                )
                self.cfg.set_child_text(el, "descr", fallback)
                descr = fallback
            taken[descr.lower()] = el.tag

    def _reserved(self, names: List[str]) -> Set[str]:
        if not names:
            return set()
        try:
            out = run_php(_RESERVED_PHP, data=json.dumps(names))
            return set(php_result(out))
        except Exception as e:  # pylint: disable=broad-except
            self.error("Unable to check names against pfSense: %s", e)
            return set()

    # -- routes, gateways and DNS ------------------------------------------

    def _iface_network(self, slug: str, version: int):
        el = self.cfg.find("interfaces/%s" % slug)
        if el is None:
            return None
        ip = el.findtext("ipaddr" if version == 4 else "ipaddrv6")
        bits = el.findtext("subnet" if version == 4 else "subnetv6")
        try:
            return ipaddress.ip_interface("%s/%s" % (ip, bits)).network
        except ValueError:
            return None

    def _routes(self):
        """(iface name or None, route) pairs from every place cloud-init
        keeps routes: global routes and per-subnet routes and gateways."""
        for route in self.ns.iter_routes():
            yield None, route
        for iface in self.ifaces:
            for subnet in iface.get("subnets") or []:
                if subnet.get("gateway"):
                    v6 = ":" in str(subnet["gateway"])
                    yield iface["name"], {
                        "network": "::" if v6 else "0.0.0.0",
                        "prefix": 0,
                        "gateway": subnet["gateway"],
                    }
                for route in subnet.get("routes") or []:
                    yield iface["name"], route

    def _gateway_slug(self, iface_name, gateway) -> Optional[str]:
        if iface_name and iface_name in self.slug_of:
            return self.slug_of[iface_name]
        # A global route: use the interface whose subnet holds the gateway.
        for name, slug in self.slug_of.items():
            network = self._iface_network(slug, gateway.version)
            if network and gateway in network:
                return slug
        return None

    def _ensure_gateway(self, slug: str, gateway) -> str:
        proto = "inet" if gateway.version == 4 else "inet6"
        items = self.cfg.findall("gateways/gateway_item")
        for el in items:
            if el.findtext("interface") == slug and el.findtext(
                "gateway"
            ) == str(gateway):
                return el.findtext("name")
        descr = self.cfg.get_text("interfaces/%s/descr" % slug) or slug.upper()
        names = {el.findtext("name") for el in items}
        index = 0
        name = _gateway_name(descr, index)
        while name in names:
            index += 1
            name = _gateway_name(descr, index)
        data = {
            "interface": slug,
            "gateway": str(gateway),
            "name": name,
            "weight": "1",
            "ipprotocol": proto,
            "descr": "cloud-init",
        }
        network = self._iface_network(slug, gateway.version)
        if network is None or gateway not in network:
            # netplan on-link: the gateway is reachable on the link even
            # though it's outside the interface subnet.
            data["nonlocalgateway"] = ""
        self.cfg.append("gateways", "gateway_item", data)
        return name

    def _render_routes(self):
        for iface_name, route in self._routes():
            gw = route.get("gateway")
            if not gw:
                continue
            try:
                gateway = ipaddress.ip_address(gw)
                prefix = route.get("prefix")
                if prefix is None:
                    prefix = route.get("netmask") or 0
                network = ipaddress.ip_network(
                    "%s/%s" % (route.get("network"), prefix), strict=False
                )
            except (TypeError, ValueError):
                self.error("Invalid route %r", route)
                continue
            slug = self._gateway_slug(iface_name, gateway)
            if not slug:
                self.error(
                    "No interface for gateway %s (route %s)", gw, network
                )
                continue
            name = self._ensure_gateway(slug, gateway)
            if network.prefixlen == 0:
                key = "defaultgw4" if network.version == 4 else "defaultgw6"
                current = self.cfg.get_text("gateways/%s" % key)
                if current and current != name:
                    self.error(
                        "More than one default route for IPv%d; keeping %s",
                        network.version,
                        current,
                    )
                    continue
                self.cfg.set_text("gateways/%s" % key, name)
                continue
            for el in self.cfg.findall("staticroutes/route"):
                if el.findtext("network") == str(network):
                    self.cfg.set_child_text(el, "gateway", name)
                    break
            else:
                self.cfg.append(
                    "staticroutes",
                    "route",
                    {
                        "network": str(network),
                        "gateway": name,
                        "descr": "cloud-init",
                    },
                )

    def _render_dns(self):
        servers = list(self.ns.dns_nameservers)
        for iface in self.ifaces:
            for subnet in iface.get("subnets") or []:
                servers.extend(subnet.get("dns_nameservers") or [])
        elements = self.cfg.findall("system/dnsserver")
        existing = [el.text for el in elements if el.text]
        # The factory config has one empty <dnsserver/>; fill those first.
        empty = [el for el in elements if not el.text]
        system = self.cfg.ensure("system")
        for server in servers:
            if server in existing:
                continue
            if empty:
                self.cfg.set_element_text(empty.pop(0), server)
            else:
                self.cfg.append(system, "dnsserver", server)
            existing.append(server)
        if self.ns.dns_searchdomains or any(
            subnet.get("dns_search")
            for iface in self.ifaces
            for subnet in iface.get("subnets") or []
        ):
            LOG.info(
                "Ignoring DNS search domains: pfSense has a single domain"
                " (system/domain), set from the hostname"
            )
