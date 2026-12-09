# This file is part of cloud-init. See LICENSE file for license information.
"""Read, edit and commit pfSense's config.xml.

pfSense keeps its whole configuration in ``/cf/conf/config.xml``. This module
edits that file in Python but always commits through pfSense's own PHP
``write_config()``, so cloud-init gets pfSense's lock, config-history backup,
``<revision>`` entry, safe write, validation re-parse (with fallback to the
last backup) and ``/tmp/config.cache`` regeneration, without reimplementing
any of them.

Usage::

    with PfSenseConfig("cloud-init: set hostname") as cfg:
        cfg.set_text("system/hostname", "fw1")

Edits are made in place on the parsed lxml tree, so element order, attributes,
CDATA sections and elements cloud-init doesn't know about are preserved. The
file is only committed if something changed, and only if the ``with`` block
exits without an exception.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Union

from cloudinit import subp

try:
    from lxml import etree
except ImportError:
    # Only pfSense has lxml (the cloud-init-uki port depends on py-lxml).
    # Elsewhere this module must still import, because cloudinit.net.renderers
    # loads every renderer: the pfSense renderer then reports itself
    # unavailable instead of breaking cloud-init.
    etree = None

HAS_LXML = etree is not None

LOG = logging.getLogger(__name__)

CONFIG_PATH = "/cf/conf/config.xml"

# Commit through pfSense's own config library. write_config()'s third argument
# ($write_config_only) returns right after the lock, backup, revision, write,
# validation re-parse and cache regeneration, before CARP sync, package
# write_config hooks and AutoConfigBackup (config.lib.inc, RELENG_2_7_2).
_COMMIT_PHP = r"""<?php
require_once("/etc/inc/config.inc");
$tmp = $argv[1];
$desc = $argv[2];
$backup = ($argv[3] === "1");
$new = parse_xml_config($tmp, array(g_get("xml_rootobj"), "pfsense"));
if (!is_array($new)) {
    fwrite(STDERR, "cloud-init: pfSense rejected the edited config.xml\n");
    exit(2);
}
global $config;
$config = $new;
$ret = write_config($desc, $backup, true);
if (!is_array($ret)) {
    fwrite(STDERR, "cloud-init: write_config() failed\n");
    exit(3);
}
exit(0);
"""

# Marks the line a PHP helper prints its JSON result on. pfSense prints
# progress dots on stdout while /var/run/booting exists, so results can't be
# read from stdout as-is.
RESULT_MARKER = "CLOUDINIT_RESULT:"

# Each cloud-init stage is its own process, so this module-level flag gives
# "back up on the first commit of each stage only": a run that creates ten
# users doesn't push the learner-visible config history out.
_backed_up_this_process = False


class PfSenseConfigError(Exception):
    """config.xml couldn't be parsed, edited or committed."""


class PfSenseConfig:
    """One edit session on pfSense's config.xml."""

    def __init__(
        self,
        description: str,
        path: Optional[str] = None,
        backup: Optional[bool] = None,
    ):
        self.description = description
        self.path = path or CONFIG_PATH
        self._backup = backup
        self._dirty = False
        if not HAS_LXML:
            raise PfSenseConfigError(
                "Editing pfSense's config.xml needs the lxml Python package"
            )
        parser = etree.XMLParser(strip_cdata=False, remove_blank_text=False)
        try:
            self.tree = etree.parse(self.path, parser)
        except (OSError, etree.XMLSyntaxError) as e:
            raise PfSenseConfigError(
                "Unable to read pfSense config %s: %s" % (self.path, e)
            ) from e
        self.root = self.tree.getroot()

    def __enter__(self) -> "PfSenseConfig":
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None and self._dirty:
            self.commit()
        return False

    @property
    def dirty(self) -> bool:
        return self._dirty

    def mark_dirty(self) -> None:
        self._dirty = True

    # Reading -------------------------------------------------------------

    def find(self, path: str) -> Optional[etree._Element]:
        """First element at ``path`` (relative to <pfsense>), or None."""
        return self.root.find(path)

    def findall(self, path: str) -> List[etree._Element]:
        return self.root.findall(path)

    def get_text(self, path: str, default: Optional[str] = None):
        """Text of the element at ``path``. Empty elements give ""."""
        el = self.find(path)
        if el is None:
            return default
        return el.text or ""

    # Editing -------------------------------------------------------------

    def ensure(self, path: str) -> etree._Element:
        """Return the element at ``path``, creating missing ancestors."""
        el = self.root
        for tag in path.strip("/").split("/"):
            child = el.find(tag)
            if child is None:
                child = etree.SubElement(el, tag)
                self._dirty = True
            el = child
        return el

    def set_text(self, path: str, value: Optional[str]) -> bool:
        """Set the text of the element at ``path``, creating it if needed.

        Returns True if the value changed.
        """
        el = self.ensure(path)
        return self.set_element_text(el, value)

    def set_element_text(self, el: etree._Element, value) -> bool:
        new = "" if value is None else str(value)
        if (el.text or "") == new and len(el) == 0:
            return False
        for child in list(el):
            el.remove(child)
        el.text = new
        self._dirty = True
        return True

    def set_child_text(self, parent: etree._Element, tag: str, value) -> bool:
        """Set ``parent/<tag>`` text, creating the child if needed."""
        child = parent.find(tag)
        if child is None:
            child = etree.SubElement(parent, tag)
            self._dirty = True
        return self.set_element_text(child, value)

    def remove_child(self, parent: etree._Element, tag: str) -> bool:
        removed = False
        for child in parent.findall(tag):
            parent.remove(child)
            removed = True
        if removed:
            self._dirty = True
        return removed

    def append(
        self,
        parent: Union[str, etree._Element],
        tag: str,
        data: Union[Dict, str, None],
    ) -> etree._Element:
        """Append a new ``<tag>`` built from ``data`` under ``parent``.

        ``data`` maps child tags to text (str/None), to a dict (nested
        element), or to a list (repeated children with the same tag).
        """
        if isinstance(parent, str):
            parent = self.ensure(parent)
        el = _build(tag, data)
        _match_indent(parent, el)
        parent.append(el)
        self._dirty = True
        return el

    def remove(self, el: etree._Element) -> None:
        parent = el.getparent()
        if parent is None:
            raise PfSenseConfigError("Refusing to remove the root element")
        parent.remove(el)
        self._dirty = True

    # Committing ----------------------------------------------------------

    def serialize(self) -> bytes:
        return etree.tostring(
            self.tree, xml_declaration=True, encoding="utf-8"
        )

    def commit(self) -> None:
        """Commit the edited tree through pfSense's write_config()."""
        global _backed_up_this_process
        backup = (
            self._backup
            if self._backup is not None
            else not _backed_up_this_process
        )
        conf_dir = os.path.dirname(self.path) or "."
        fd, tmp = tempfile.mkstemp(
            prefix=".cloud-init-", suffix=".xml", dir=conf_dir
        )
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(self.serialize())
            try:
                run_php(
                    _COMMIT_PHP,
                    args=(tmp, self.description, "1" if backup else "0"),
                )
            except subp.ProcessExecutionError as e:
                raise PfSenseConfigError(
                    "pfSense write_config() failed for %r: %s"
                    % (self.description, e)
                ) from e
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
        if backup:
            _backed_up_this_process = True
        self._dirty = False
        LOG.debug("Committed pfSense config: %s", self.description)


def run_php(
    script: str, args: Iterable[str] = (), data: Optional[str] = None
) -> str:
    """Run a PHP script with pfSense's PHP CLI and return its stdout.

    The script goes in a private temp file rather than on stdin, so stdin
    stays free for secrets such as passwords (never pass those as args:
    they'd show up in ps).
    """
    fd, path = tempfile.mkstemp(prefix="cloud-init-", suffix=".php")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(script)
        out, _ = subp.subp(
            ["php", "-f", path, "--", *args], data=data, capture=True
        )
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    return out


def php_result(out: str) -> Any:
    """Decode the JSON a PHP helper printed after RESULT_MARKER."""
    for line in reversed(out.splitlines()):
        idx = line.find(RESULT_MARKER)
        if idx != -1:
            return json.loads(line[idx + len(RESULT_MARKER) :])
    raise PfSenseConfigError("PHP helper returned no result: %r" % out)


def php_apply(calls: str, includes: Iterable[str] = ()) -> str:
    """Run pfSense apply/sync functions (for example
    ``local_reset_accounts();``) against a freshly parsed config.xml."""
    requires = "".join(
        'require_once("/etc/inc/%s");\n' % inc for inc in includes
    )
    return run_php(
        '<?php\nrequire_once("/etc/inc/config.inc");\n'
        + requires
        + "global $config;\n$config = parse_config(true);\n"
        + calls
        + "\n"
    )


def _build(tag: str, data) -> etree._Element:
    el = etree.Element(tag)
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, list):
                for item in value:
                    el.append(_build(key, item))
            else:
                el.append(_build(key, value))
    elif data is not None:
        el.text = str(data)
    return el


def _match_indent(parent: etree._Element, el: etree._Element) -> None:
    """Indent a new subtree like its siblings, so the file stays readable.

    Purely cosmetic: pfSense's parser skips whitespace, and write_config()
    re-serializes the file in its own format anyway.
    """
    depth = 0
    p = parent
    while p.getparent() is not None:
        depth += 1
        p = p.getparent()
    etree.indent(el, space="\t", level=depth + 1)
    child_indent = "\n" + "\t" * (depth + 1)
    if len(parent):
        last = parent[-1]
        el.tail = last.tail
        last.tail = child_indent
    else:
        parent.text = child_indent
        el.tail = "\n" + "\t" * depth
