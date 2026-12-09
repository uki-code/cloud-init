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
- An interface keeps the slug of the assignment that has its name (or, for
  a default-named assignment, its device); new interfaces take ``lan`` if
  it was never used, else one past the highest ``optN`` referenced anywhere.
  The pod NIC keeps ``wan``. Underlay assignments that aren't in the network
  config are removed the way pfSense's own Delete does it.
- Bonds become LAGGs, VLANs become VLAN devices and bridges become bridges;
  each is then assigned like any other interface.
- Routes become gateways plus static routes; a default route becomes the
  default gateway. ``system/dnsserver`` is set from the nameservers of the
  default-route interface(s).

cloud-init owns the underlay: lab NICs and the VLANs, LAGGs and bridges made
of them, their gateways and the routes through those, the default gateway
and the DNS servers. Overlays (VPN and tunnel devices, their gateways and
routes, bridges with an overlay member, and a default gateway set to one of
them or to a gateway group) belong to configuration management and are left
alone. Only fields cloud-init owns are written, so rendering the same config
twice changes nothing. Problems (unsupported config, names pfSense would
reject) don't stop the render: everything that can be written is committed,
then :class:`PfSenseRenderError` is raised so ``cloud-init status`` reports
an error and the build fails loudly instead of booting a half-configured
box.
"""

import ipaddress
import json
import logging
import re
from typing import Dict, List, Optional, Set

from cloudinit import net, util
from cloudinit.distros.pfsense_config import (
    HAS_LXML,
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

# cloud-init owns the underlay (lab NICs, and VLANs, LAGGs and bridges of
# them); configuration management owns overlays: VPN and tunnel devices,
# which pfSense services create later in boot. cloud-init never removes or
# edits an overlay's assignment, gateways or routes, or a bridge that has an
# overlay member. lo, enc and pfsync are system devices, never ours either.
_OVERLAY_DEVICE = re.compile(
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
    return HAS_LXML and util.is_PFSense()


def _bad_chars_removed(name: str) -> str:
    """pfSense's remove_bad_chars() (interfaces.php)."""
    return re.sub(r"[^A-Za-z0-9_]", "", name)


def _is_default_name(descr: Optional[str], slug: str) -> bool:
    """A description nobody chose: empty, cloud-init's ethN, or pfSense's
    own default (WAN, LAN, OPTn)."""
    if not descr:
        return True
    return (
        bool(re.fullmatch(r"eth\d+", descr)) or descr.upper() == slug.upper()
    )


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
        # What this render removed: an overlay default gateway may depend on
        # it (see _render_default_gateways).
        self.removed_interfaces = False
        self.removed_gateways: Set[str] = set()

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

        # Resolve every interface to its device first.
        for iface in physical + members:
            self._resolve_physical(iface)
        for bond in bonds:
            self._render_lagg(bond, bond_members)
        for vlan in vlans:
            self._render_vlan(vlan)
        for bridge in bridges:
            self._reserve_bridge(bridge)

        wanted = [
            i
            for i in physical + bonds + vlans + bridges
            if i["name"] in self.device_of
        ]
        # Slugs in use anywhere, before anything is removed: a removed
        # interface's slug is never handed out again (see _next_slug).
        self.used_slugs = self._referenced_slugs()
        matches = self._match_existing(wanted)
        self._remove_unmatched(set(matches.values()))
        for iface in wanted:
            self._assign(iface, matches.get(iface["name"]))
        for bridge in bridges:
            self._render_bridge_members(bridge)
        self._remove_stale_devices(bonds, vlans, bridges)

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

    # -- overlays (configuration management's, never cloud-init's) ---------

    def _is_overlay_slug(self, slug: str) -> bool:
        return bool(
            _OVERLAY_DEVICE.match(
                self.cfg.get_text("interfaces/%s/if" % slug) or ""
            )
        )

    def _overlay_bridges(self) -> Set[str]:
        """Bridge devices with an overlay member (an OpenVPN TAP bridged to
        a LAN, for example): they're the overlay's, not cloud-init's."""
        return {
            el.findtext("bridgeif")
            for el in self.cfg.findall("bridges/bridged")
            if any(
                self._is_overlay_slug(m)
                for m in (el.findtext("members") or "").split(",")
                if m
            )
        }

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
            # Overlay members added to the bridge stay (they're not ours).
            slugs += [
                m
                for m in (el.findtext("members") or "").split(",")
                if m and m not in slugs and self._is_overlay_slug(m)
            ]
            self.cfg.set_child_text(el, "members", ",".join(slugs))
            self.cfg.set_child_text(el, "descr", name)

    # -- interface assignment ----------------------------------------------
    #
    # An interface is identified by its network-config name (pfSense descr):
    # if lab.json says interface X is A, X keeps A's slug, so firewall, NAT
    # and VPN config that refers to the slug stays attached. Only when no
    # assignment has that name does the device decide, and only for an
    # assignment that still has a default name (ethN, empty, LAN/OPTn), so
    # naming an unnamed interface keeps its slug, while a different name at
    # the same position is a different interface (removed, then added).

    def _match_existing(self, wanted) -> Dict[str, str]:
        """Map network-config names to the existing slugs they keep."""
        interfaces = self.cfg.find("interfaces")
        existing = list(interfaces) if interfaces is not None else []
        claimed: Dict[str, str] = {}
        taken: Set[str] = set()
        for iface in wanted:  # pass 1: by name
            for el in existing:
                if (
                    el.tag not in taken
                    and el.findtext("descr") == iface["name"]
                ):
                    claimed[iface["name"]] = el.tag
                    taken.add(el.tag)
                    break
        for iface in wanted:  # pass 2: by device, default-named slugs only
            if iface["name"] in claimed:
                continue
            device = self.device_of[iface["name"]]
            for el in existing:
                if (
                    el.tag not in taken
                    and el.findtext("if") == device
                    and _is_default_name(el.findtext("descr"), el.tag)
                ):
                    claimed[iface["name"]] = el.tag
                    taken.add(el.tag)
                    break
        return claimed

    def _referenced_slugs(self) -> Set[str]:
        """Every lan/optN slug assigned or referenced anywhere in config.xml
        (element names and values, including comma-separated lists)."""
        used: Set[str] = set()
        for el in self.cfg.root.iter():
            if not isinstance(el.tag, str):
                continue
            for token in [el.tag] + re.split(r"[\s,]+", el.text or ""):
                if token == "lan" or re.fullmatch(r"opt\d+", token):
                    used.add(token)
        return used

    def _next_slug(self) -> str:
        """LAST+1: lan if it was never used, else one past the highest optN
        ever assigned or referenced. pfSense's own GUI fills gaps instead,
        but then a new interface would inherit whatever still refers to a
        removed interface's slug (outbound NAT, floating rules, VPNs...)."""
        if "lan" not in self.used_slugs:
            slug = "lan"
        else:
            numbers = [
                int(s[3:]) for s in self.used_slugs if s.startswith("opt")
            ]
            slug = "opt%d" % (max(numbers, default=0) + 1)
        self.used_slugs.add(slug)
        return slug

    def _remove_unmatched(self, kept: Set[str]):
        interfaces = self.cfg.find("interfaces")
        if interfaces is None:
            return
        overlay_bridges = self._overlay_bridges()
        for el in list(interfaces):
            device = el.findtext("if") or ""
            if el.tag == "wan" or el.tag in kept:
                continue
            if _OVERLAY_DEVICE.match(device) or device in overlay_bridges:
                continue
            self._remove_interface(el)

    def _remove_interface(self, el):
        """Remove an interface the way pfSense's own Interfaces > Assignments
        "Delete" does (interfaces_assign.php), plus what cloud-init owns."""
        slug = el.tag
        LOG.info(
            "Removing interface %s (%s, %s): not in network config",
            slug,
            el.findtext("descr") or "",
            el.findtext("if") or "",
        )
        blockers = self._removal_blockers(slug)
        if blockers:
            # pfSense refuses these deletes; they're not cloud-init's to undo.
            # The assignment still goes (pfSense won't boot with an assigned
            # interface whose device is missing), and its rules are kept.
            self.error(
                "Interface %s was removed, but it is still used by %s;"
                " its firewall rules were kept",
                slug,
                ", ".join(blockers),
            )
        else:
            for kind in ("dhcpd", "dhcpdv6"):
                parent = self.cfg.find(kind)
                if parent is not None:
                    self.cfg.remove_child(parent, slug)
            for rule in self.cfg.findall("filter/rule"):
                if rule.findtext("interface") == slug:
                    self.cfg.remove(rule)
            for rule in self.cfg.findall("nat/rule"):
                if rule.findtext("interface") == slug:
                    self.cfg.remove_child(rule, "interface")
        # Gateways are cloud-init's: drop this interface's, and its routes.
        self.removed_interfaces = True
        removed = set()
        for gw in self.cfg.findall("gateways/gateway_item"):
            if gw.findtext("interface") == slug:
                removed.add(gw.findtext("name"))
                self.cfg.remove(gw)
        self.removed_gateways |= removed
        for route in self.cfg.findall("staticroutes/route"):
            if route.findtext("gateway") in removed:
                self.cfg.remove(route)
        self.cfg.remove(el)

    def _removal_blockers(self, slug: str) -> List[str]:
        def has(path, field):
            return any(
                slug in re.split(r"[\s,]+", e.findtext(field) or "")
                for e in self.cfg.findall(path)
            )

        found = []
        if has("ifgroups/ifgroupentry", "members"):
            found.append("an interface group")
        if has("gres/gre", "if"):
            found.append("a GRE tunnel")
        if has("gifs/gif", "if"):
            found.append("a GIF tunnel")
        if any(
            q.findtext("interface") == slug
            for q in self.cfg.findall("shaper/queue")
        ):
            found.append("a traffic shaper queue")
        return found

    def _remove_stale_devices(self, bonds, vlans, bridges):
        """Drop VLAN, LAGG and bridge devices the network config no longer
        has (they're cloud-init's)."""
        interfaces = self.cfg.find("interfaces")
        assigned = {
            el.findtext("if")
            for el in (interfaces if interfaces is not None else [])
        }
        keep = {self.device_of.get(i["name"]) for i in bonds + vlans + bridges}
        keep |= self._overlay_bridges()
        for path, field in (
            ("vlans/vlan", "vlanif"),
            ("bridges/bridged", "bridgeif"),
            ("laggs/lagg", "laggif"),
        ):
            for el in self.cfg.findall(path):
                device = el.findtext(field)
                if device not in keep and device not in assigned:
                    LOG.info("Removing %s: not in network config", device)
                    self.cfg.remove(el)

    def _assign(self, iface, slug: Optional[str]):
        name = iface["name"]
        device = self.device_of[name]
        interfaces = self.cfg.ensure("interfaces")
        el = interfaces.find(slug) if slug else None
        if el is None:
            # wan keeps the pod NIC even on a disk's first render.
            for candidate in interfaces:
                if (
                    candidate.tag == "wan"
                    and candidate.findtext("if") == device
                ):
                    el = candidate
                    break
        if el is None:
            el = self.cfg.append(interfaces, self._next_slug(), {})
        slug = str(el.tag)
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
        else:
            self.cfg.remove_child(el, "mtu")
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
        """Make our interface names valid pfSense descriptions.

        Problems with the names themselves (characters, reserved words,
        duplicates among them, shadowing a slug) get a safe fallback and an
        error. A clash with something configured after cloud-init (aliases,
        interface groups, VPN interfaces) only warns: renaming the interface
        would break every rule that refers to it by name.
        """
        interfaces = self.cfg.find("interfaces")
        if interfaces is None:
            return
        ours = set(self.slug_of.values())
        entries = [(el, el.findtext("descr")) for el in interfaces]
        reserved = self._reserved(
            [d for el, d in entries if d and el.tag in ours]
        )
        others = {
            (el.findtext("descr") or "").lower(): el.tag
            for el in interfaces
            if el.tag not in ours and el.findtext("descr")
        }
        for el in self.cfg.findall("aliases/alias"):
            others[(el.findtext("name") or "").lower()] = "alias"
        for el in self.cfg.findall("ifgroups/ifgroupentry"):
            others[(el.findtext("ifname") or "").lower()] = "interface group"
        slugs = {el.tag.lower() for el in interfaces}
        taken: Dict[str, str] = {}
        for el, descr in entries:
            if not descr or el.tag not in ours:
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
                    % taken[descr.lower()]
                )
            elif descr.lower() in slugs and descr.lower() != el.tag:
                problem = "shadows the interface slug %s" % descr.lower()
            if problem:
                fallback = _bad_chars_removed(descr)
                if (
                    not fallback
                    or fallback.isdigit()
                    or fallback.startswith("pkg_")
                    or fallback.lower() in taken
                    or fallback.lower() in others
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
            elif descr.lower() in others:
                LOG.warning(
                    "Interface name %r on %s is also used by %s (%s); pfSense"
                    " treats names case-insensitively, so references by name"
                    " may be ambiguous",
                    descr,
                    el.tag,
                    others[descr.lower()],
                    descr,
                )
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

    def _render_routes(self):
        """Underlay gateways and the routes through them are cloud-init's:
        render exactly what the network config says, keeping each existing
        gateway's name (and so every reference to it) when only its address
        changes. Static routes through gateways cloud-init doesn't manage
        (overlay gateways) are left alone, and so is a default gateway that
        something else set (see _render_default_gateways)."""
        wanted_gw: Dict[tuple, List] = {}  # (slug, family) -> [ip, ...]
        routes = []  # (network, slug, ip)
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
            key = (slug, gateway.version)
            if gateway not in wanted_gw.setdefault(key, []):
                wanted_gw[key].append(gateway)
            routes.append((network, slug, gateway))

        # Routes are cloud-init's when their gateway is: a gateway_item on
        # an interface cloud-init configures. Routes through other gateways
        # (an IPsec VTI's or OpenVPN's dynamic gateway) are VPN config.
        ours = set(self.slug_of.values())
        managed_gw = {
            el.findtext("name")
            for el in self.cfg.findall("gateways/gateway_item")
            if el.findtext("interface") in ours
        }
        names = self._reconcile_gateways(wanted_gw)
        managed_gw.update(names.values())

        defaults: Dict[int, str] = {}
        static: Dict[str, str] = {}
        for network, slug, gateway in routes:
            name = names[(slug, str(gateway))]
            if network.prefixlen == 0:
                if (
                    network.version in defaults
                    and defaults[network.version] != name
                ):
                    self.error(
                        "More than one IPv%d default route; using %s",
                        network.version,
                        defaults[network.version],
                    )
                    continue
                defaults[network.version] = name
            else:
                static[str(network)] = name

        for el in self.cfg.findall("staticroutes/route"):
            dest = el.findtext("network")
            if dest in static:
                self.cfg.set_child_text(el, "gateway", static.pop(dest))
            elif el.findtext("gateway") in managed_gw:
                self.cfg.remove(el)
        for dest, name in static.items():
            self.cfg.append(
                "staticroutes",
                "route",
                {"network": dest, "gateway": name, "descr": "cloud-init"},
            )

        self._render_default_gateways(defaults, managed_gw)

    def _render_default_gateways(self, defaults, managed_gw):
        """The default gateway is the network config's, unless something
        else (an overlay gateway or a gateway group, set by configuration
        management) holds it. That holds across re-renders, except one that
        removed an interface or gateway: the overlay default may depend on
        what was removed, and pfSense installs no default route at all for
        a gateway that no longer exists, so the network config's default
        is restored."""
        for version, key in ((4, "defaultgw4"), (6, "defaultgw6")):
            if version in defaults:
                value = defaults[version]
            elif self._uses_dhcp(version):
                value = ""  # pfSense "automatic": a DHCP gateway may apply
            else:
                value = "-"  # no default route, as the network config says
            current = self.cfg.get_text("gateways/%s" % key)
            if current not in (None, "", "-") and current not in (
                managed_gw | self.removed_gateways
            ):
                if not (self.removed_interfaces or self.removed_gateways):
                    LOG.info(
                        "Keeping default gateway %s: not cloud-init's",
                        current,
                    )
                    continue
                LOG.warning(
                    "Default gateway %s isn't cloud-init's, but this render"
                    " removed interfaces or gateways it may depend on;"
                    " using the network config's default instead",
                    current,
                )
            self.cfg.set_text("gateways/%s" % key, value)

    def _reconcile_gateways(self, wanted_gw) -> Dict[tuple, str]:
        """Make gateway_item match wanted_gw; return {(slug, ip): name}."""
        names: Dict[tuple, str] = {}
        items = self.cfg.findall("gateways/gateway_item")
        for (slug, version), ips in wanted_gw.items():
            proto = "inet" if version == 4 else "inet6"
            mine = [
                el
                for el in items
                if el.findtext("interface") == slug
                and (el.findtext("ipprotocol") or "inet") == proto
            ]
            spare = [
                el
                for el in mine
                if el.findtext("gateway") not in map(str, ips)
            ]
            for ip in ips:
                el = next(
                    (e for e in mine if e.findtext("gateway") == str(ip)), None
                )
                if el is None and spare:
                    el = spare.pop(
                        0
                    )  # same gateway, new address: keep its name
                    self.cfg.set_child_text(el, "gateway", str(ip))
                if el is None:
                    el = self._new_gateway(slug, ip, proto)
                self._set_nonlocal(el, slug, ip)
                names[(slug, str(ip))] = el.findtext("name")
            for el in spare:
                self.removed_gateways.add(el.findtext("name"))
                self.cfg.remove(el)
        # Gateways on interfaces that no longer have any route are stale.
        for el in self.cfg.findall("gateways/gateway_item"):
            key = (
                el.findtext("interface"),
                6 if el.findtext("ipprotocol") == "inet6" else 4,
            )
            if (
                key not in wanted_gw
                and el.findtext("interface") in self.slug_of.values()
            ):
                self.removed_gateways.add(el.findtext("name"))
                self.cfg.remove(el)
        return names

    def _new_gateway(self, slug, ip, proto):
        descr = self.cfg.get_text("interfaces/%s/descr" % slug) or slug.upper()
        taken = {
            el.findtext("name")
            for el in self.cfg.findall("gateways/gateway_item")
        }
        index = 0
        name = _gateway_name(descr, index)
        while name in taken:
            index += 1
            name = _gateway_name(descr, index)
        return self.cfg.append(
            "gateways",
            "gateway_item",
            {
                "interface": slug,
                "gateway": str(ip),
                "name": name,
                "weight": "1",
                "ipprotocol": proto,
                "descr": "cloud-init",
            },
        )

    def _set_nonlocal(self, el, slug, ip):
        network = self._iface_network(slug, ip.version)
        if network is None or ip not in network:
            # netplan on-link: reachable on the link though outside the subnet.
            if el.find("nonlocalgateway") is None:
                self.cfg.set_child_text(el, "nonlocalgateway", "")
        else:
            self.cfg.remove_child(el, "nonlocalgateway")

    def _uses_dhcp(self, version: int) -> bool:
        kinds = ("dhcp", "dhcp4") if version == 4 else ("dhcp6",)
        return any(
            subnet.get("type") in kinds
            for iface in self.ifaces
            for subnet in iface.get("subnets") or []
        )

    def _render_dns(self):
        """system/dnsserver is cloud-init's: the nameservers of the
        interface(s) that carry the default route (the firewall's upstream
        side), or every interface's when there's no default route. Pooling
        every interface's would send forwarded queries to segment-internal
        servers, because Unbound spreads them across all upstreams."""
        own: Set[str] = set()
        for el in self.cfg.findall("interfaces/*"):
            own.update(
                filter(None, (el.findtext("ipaddr"), el.findtext("ipaddrv6")))
            )

        def nameservers(iface):
            found: List[str] = []
            for subnet in iface.get("subnets") or []:
                found.extend(subnet.get("dns_nameservers") or [])
            return found

        upstream_names = []
        for iface in self.ifaces:
            for subnet in iface.get("subnets") or []:
                if subnet.get("gateway") or any(
                    str(r.get("prefix", r.get("netmask")))
                    in ("0", "0.0.0.0", "::")
                    for r in subnet.get("routes") or []
                ):
                    upstream_names.append(iface["name"])
                    break
        for route in self.ns.iter_routes():
            if str(route.get("prefix", route.get("netmask"))) in (
                "0",
                "0.0.0.0",
            ):
                upstream_names.extend(self.slug_of)  # global default: all
        servers = []
        for iface in self.ifaces:
            if iface["name"] in upstream_names:
                servers.extend(nameservers(iface))
        if not servers:
            servers = list(self.ns.dns_nameservers)
            for iface in self.ifaces:
                servers.extend(nameservers(iface))
        wanted = []
        for server in servers:
            if server not in wanted and server not in own:
                wanted.append(server)

        system = self.cfg.ensure("system")
        current = [el.text or "" for el in system.findall("dnsserver")]
        per_server = [
            el for el in system if re.fullmatch(r"dns\d+(gw|host)", el.tag)
        ]
        if current != wanted or per_server:
            for el in system.findall("dnsserver") + per_server:
                self.cfg.remove(el)
            for server in wanted:
                self.cfg.append(system, "dnsserver", server)
        if self.ns.dns_searchdomains or any(
            subnet.get("dns_search")
            for iface in self.ifaces
            for subnet in iface.get("subnets") or []
        ):
            LOG.info(
                "Ignoring DNS search domains: pfSense has a single domain"
                " (system/domain), set from the hostname"
            )
