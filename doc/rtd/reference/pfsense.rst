.. _pfsense:

pfSense
*******

pfSense is FreeBSD underneath, but it owns most of the system configuration:
interfaces, routes, DNS servers, users, groups and the hostname all live in
:file:`/cf/conf/config.xml`, and pfSense rebuilds the system from that file
every time it boots. cloud-init therefore configures pfSense by editing
:file:`config.xml`, not by running ``ifconfig``, writing :file:`/etc/rc.conf`
or calling ``pw``.

This page describes the ``pfsense`` distro, the ``pfsense`` network renderer
and how they fit into pfSense's boot. It covers pfSense CE 2.7.2.

Detection
=========

pfSense is detected from :file:`/etc/platform` and :file:`/etc/version`. It
is in the FreeBSD OS family, so ``util.is_FreeBSD()`` is true on pfSense, and
``util.is_PFSense()`` tells the two apart. The ``pfsense`` variant of
:file:`config/cloud.cfg.tmpl` selects ``distro: pfsense`` and
``renderers: ['pfsense']``. Packages should render the template with
``--distro=pfsense``, because a build host is usually plain FreeBSD.

When each stage runs
====================

pfSense's ``/etc/rc`` (``pfSense-rc``) doesn't run ``rc.d`` scripts through
``rcorder`` and never reads ``cloudinit_enable`` from :file:`/etc/rc.conf`,
so each stage is wired into one of pfSense's own hooks. The package that
installs cloud-init does this (see ``net/cloud-init-uki`` in the UKI ports
tree):

=================  ==========================================  ===============================================
Stage              Hook                                        Why there
=================  ==========================================  ===============================================
``init-local``     :file:`/etc/rc.custom_boot_early`           Runs before ``rc.bootup`` reads
                                                               :file:`config.xml`, so the rendered network
                                                               config is what pfSense boots with. Nothing has
                                                               to be reloaded.
``init``           a ``system/shellcmd`` entry                 Runs after interfaces, routes, DNS, ``sshd``
                                                               and the account sync are up.
``config``,        :file:`/usr/local/etc/rc.d/cloudinit.sh`    ``rc.start_packages`` runs it late in boot, in
``final``                                                      parallel with other packages and again on
                                                               package restarts, so it runs both stages in
                                                               order, once per boot.
=================  ==========================================  ===============================================

Each hook calls the stage's ``rc.d`` script with ``onestart``, which keeps
the usual ``cloud-init.disabled`` and ``kernel_options`` checks.

Modules
=======

The ``pfsense`` variant runs only modules that are safe on pfSense:

* ``init``: ``seed_random``, ``bootcmd``, ``write_files``, ``set_hostname``,
  ``update_hostname``, ``users_groups``, ``set_passwords``
* ``config``: ``runcmd``
* ``final``: ``write_files_deferred``, the ``scripts_*`` modules,
  ``final_message``, ``power_state_change``

pfSense owns the rest: it grows the root file system itself, generates
``sshd`` host keys and :file:`sshd_config`, regenerates :file:`/etc/hosts`,
and manages time, locale and packages.

Editing config.xml
==================

``cloudinit.distros.pfsense_config.PfSenseConfig`` parses
:file:`config.xml` once per operation and edits elements in place, so element
order, attributes, CDATA and elements cloud-init doesn't know about are kept.
It commits through pfSense's own PHP:

.. code-block:: php

   $config = parse_xml_config($edited_copy, array(g_get("xml_rootobj"), "pfsense"));
   write_config($description, $backup, true);

That gives cloud-init pfSense's lock, its config-history backup, a
``<revision>`` entry, the safe write, a validation re-parse (with fallback to
the last backup) and regeneration of :file:`/tmp/config.cache`, which the web
GUI reads instead of :file:`config.xml`. The third argument stops before CARP
sync, package hooks and AutoConfigBackup. Only the first commit of each stage
makes a backup.

Users, groups, passwords and hostname
=====================================

* Users and groups are added to :file:`config.xml` (uids and gids from
  ``system/nextuid`` and ``system/nextgid``) and applied with pfSense's
  ``local_reset_accounts()``. Missing groups are created, as upstream does,
  unless ``create_groups`` is false. A user's shell access comes from pfSense
  privileges, for example ``user-shell-access`` on one of its groups.
* Plain-text passwords are hashed by pfSense's ``local_user_set_password()``,
  so pfSense's configured algorithm applies. Pre-hashed passwords must be
  bcrypt or SHA-512.
* ``lock_passwd`` prefixes the stored hash with ``!``. That blocks password
  login but keeps the account and SSH key login. ``expire_passwd`` is not
  supported: pfSense has no forced password change.
* SSH keys go in the user's ``<authorizedkeys>``. pfSense rewrites
  :file:`~/.ssh/authorized_keys` from it on every boot, and deletes the file
  when the element is empty.
* The hostname and domain go in ``system/hostname`` and ``system/domain``.
* ``sudo:`` rules are written to
  :file:`/usr/local/etc/sudoers.d/90-cloud-init-users`, as on FreeBSD.

Network config
==============

The ``pfsense`` renderer writes network config into :file:`config.xml` during
the local stage. Every time cloud-init applies network config (on a new
instance), it renders it in full. Rendering the same config again changes
nothing.

**Ownership: underlay and overlay.**

* **cloud-init owns the underlay**, everything network config describes:
  interface addresses, names, MTU and DHCP mode; VLANs, LAGGs and bridges of
  lab interfaces; their gateways and the static routes through them; the
  default gateway; and the system DNS servers.
* **Configuration management owns overlays** and everything else:
  firewall, NAT, the DNS Resolver, and VPN and tunnel devices (IPsec,
  OpenVPN, GRE, GIF, WireGuard and similar). cloud-init never removes or
  edits an overlay's interface assignment, its gateways, the static routes
  through them, or a bridge that has an overlay member (an OpenVPN TAP
  bridged to a LAN, for example). Overlay members added to a bridge from the
  network config are kept.
* Configuration management shouldn't create underlay objects (VLANs, LAGGs,
  bridges of lab interfaces, or gateways on lab interfaces): they're
  reconciled to the network config and removed on the next render.
* If the network config removes an interface that an overlay is bound to,
  the overlay's configuration is left in place, inert: pfSense skips an IPsec
  phase 1 or GRE/GIF tunnel whose interface is missing, runs OpenVPN without
  a local address, and never stops at the interface-assignment prompt for
  VPN or tunnel devices.

**Interfaces.**

* **No renames.** ``<if>`` is the OS device found by MAC address. The
  interface name from the network config (netplan ``set-name``) becomes the
  interface description, ``<descr>``, verbatim. pfSense's GUI shows
  descriptions in upper case, but :file:`config.xml` and tools such as
  pfsensible use the stored value.
* **Identity is the name.** An interface keeps the slug (``lan``, ``optN``)
  of the assignment that has its name, so firewall, NAT and VPN config that
  refers to the slug stays attached when its addresses change or when named
  interfaces are reordered (only ``<if>`` moves).

  When no assignment has the name, cloud-init uses the device instead, but
  only for an assignment that still has a default name (empty, ``ethN``,
  ``LAN``, ``OPTn``). So naming a previously unnamed interface keeps its slug,
  while a different name at the same position is treated as another
  interface. Unnamed interfaces are named by position (``ethN``), so
  reordering them swaps their properties between the slugs.
* **New slugs are never reused.** A new interface gets ``lan`` if it was
  never used, otherwise one past the highest ``optN`` that is assigned or
  referenced anywhere in :file:`config.xml`. pfSense's GUI fills gaps, but
  then a new interface would inherit what still refers to a removed one
  (outbound NAT, floating rules, VPN bindings). The pod NIC keeps ``wan`` and
  its default description.
* **Removed interfaces** are deleted the way pfSense's own *Interfaces >
  Assignments > Delete* does it:

  - its DHCP server settings (IPv4 and IPv6) are removed;
  - firewall rules on only that interface are removed;
  - NAT port forwards lose their interface.

  Its gateways, the static routes using them, and VLAN, LAGG and bridge
  devices that are no longer configured are removed too. Other references
  stay in place, but they're inert (pfSense skips rules for missing
  interfaces), and the slug is never handed out again.

  If the interface is still in an interface group, a GRE or GIF tunnel or a
  traffic shaper queue (cases where pfSense's GUI refuses to delete it), its
  rules are kept and an error is reported. The assignment is always removed,
  because pfSense won't boot with an assigned interface whose device is
  missing.
* **Addresses:** one static IPv4 and one static IPv6 address per interface,
  or DHCP and DHCPv6.
* **Bonds, VLANs and bridges** become pfSense LAGG (``active-backup``,
  ``802.3ad``, ``balance-rr`` and ``balance-xor``), VLAN and bridge devices,
  and are assigned like any other interface. LAGG members are not assigned.

**Gateways and routes.**

* **Gateways and static routes** on lab interfaces match the network config
  exactly. A gateway whose address changes keeps its name, so rules that
  route through it by name still work. Static routes through overlay
  gateways (an IPsec VTI's, OpenVPN's, WireGuard's and similar) are left
  alone.
* **The default gateway** is the default route's gateway. Without a default
  route it is ``none``, unless an interface uses DHCP, in which case pfSense
  picks one automatically. pfSense's automatic mode would otherwise promote
  any gateway, including one that only exists for a static route, to the
  system default.

  If configuration management set the default gateway to something
  cloud-init doesn't manage (an overlay gateway or a gateway group), it's
  kept. The exception is a render that removes an interface or gateway: the
  kept default might depend on it, and pfSense installs no default route at
  all for a gateway that no longer exists, so the network config's default is
  restored and a warning is logged.
* **Non-local gateways:** a gateway outside the interface subnet is marked
  as non-local, like netplan ``on-link``.

**DNS.** ``system/dnsserver`` is set to the nameservers of the interface(s)
that carry the default route, the firewall's upstream side, or to every
interface's when there is no default route. The DNS Resolver (Unbound)
spreads forwarded queries across all of these, so pooling every interface's
nameservers would also send queries to servers meant only for one internal
segment. Per-server gateway and hostname settings are cleared. Search
domains are ignored: pfSense has a single domain, set from the hostname. The
resolver itself (forwarding, overrides) is left to configuration management.

**Names.** Interface names must be valid pfSense descriptions:

* only ``[A-Za-z0-9_]``;
* not only digits;
* no ``pkg_`` prefix;
* no reserved keyword (checked by pfSense's own ``get_pf_reserved()``);
* no case-insensitive duplicates;
* no shadowing another slug.

A name that breaks these rules gets a safe fallback and an error. A name
that clashes with something configured later, such as an alias or interface
group, only gets a warning, because renaming the interface would break the
rules that refer to it.

When something can't be rendered as asked, the renderer writes what it can,
commits it, and then raises ``PfSenseRenderError``. ``cloud-init status``
then reports an error, and pfSense still boots without stopping at the
interface-assignment prompt. If the datasource provides no network config,
cloud-init leaves pfSense's interfaces alone instead of rendering a generated
fallback.

When cloud-init runs
====================

cloud-init applies network config and per-instance modules only on a new
instance, that is, a new instance-id. Restarts, and pauses and resumes of the
same VM, don't re-run it.

On KubeVirt 1.8 and later, every newly created VM object gets a new firmware
UUID, which is the NoCloud instance-id unless it's pinned. So a lab's deploy
(a new VM cloned from the build disk) is a new instance, and cloud-init
renders the deploy's network config over the configured disk. With the
ownership above, that is safe: it changes only what cloud-init owns, and
only where the config changed. The ``pfsense`` variant creates no default
user, so user-data without ``users`` adds no accounts.
