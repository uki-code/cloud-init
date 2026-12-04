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
the local stage:

* **No renames.** ``<if>`` is the OS device found by MAC address, and the
  interface name from the network config (netplan ``set-name``) becomes the
  interface description, ``<descr>``, verbatim. pfSense's GUI shows
  descriptions in upper case, but :file:`config.xml` and tools such as
  pfsensible use the stored value.
* **Slugs follow pfSense.** A device that is already assigned keeps its slug,
  so the first NIC keeps ``wan`` and its default description. Other interfaces
  take ``lan``, then the lowest free ``optN``, in network-config order.
  Assignments of devices that aren't in the network config are dropped,
  except ``wan`` and devices that pfSense services create later in boot.
* **Addresses:** one static IPv4 and one static IPv6 address per interface,
  or DHCP and DHCPv6.
* **Bonds, VLANs and bridges** become pfSense LAGG (``active-backup``,
  ``802.3ad``, ``balance-rr`` and ``balance-xor``), VLAN and bridge devices,
  and are assigned like any other interface. LAGG members are not assigned.
* **Routes** become gateways and static routes, and a default route becomes
  ``defaultgw4`` or ``defaultgw6``. A gateway outside the interface subnet is
  marked as a non-local gateway, like netplan ``on-link``.
* **DNS servers** are added to ``system/dnsserver``. Search domains are
  ignored: pfSense has a single domain, set from the hostname.

Only fields cloud-init owns are written, so rendering the same config again
changes nothing.

When something can't be rendered as asked (unsupported config, or an
interface name pfSense would reject), the renderer writes a safe fallback,
commits everything it can, and then raises ``PfSenseRenderError``.
``cloud-init status`` then reports an error, and pfSense still boots without
stopping at the interface-assignment prompt. Name checks follow pfSense's GUI
rules (only ``[A-Za-z0-9_]``, not only digits, no ``pkg_`` prefix, no
reserved keywords, which pfSense's own ``get_pf_reserved()`` checks, and no
case-insensitive duplicates). They also reject names that shadow another
interface's slug.

When cloud-init runs
====================

cloud-init configures a pfSense instance once, on its first boot, from the
factory or base-image :file:`config.xml`. Later boots of the same instance
don't re-render the network config, so changes made by people or by
configuration management afterwards are kept. To change interfaces, build a
new instance.
