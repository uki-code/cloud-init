# This file is part of cloud-init. See LICENSE file for license information.
import os
import shutil
from unittest import mock

import pytest
from lxml import etree

from cloudinit import subp
from cloudinit.distros import pfsense_config
from cloudinit.distros.pfsense_config import PfSenseConfig, PfSenseConfigError
from tests.unittests.helpers import cloud_init_project_dir

FACTORY = cloud_init_project_dir("tests/data/pfsense/config.factory-2.7.2.xml")
M_SUBP = "cloudinit.distros.pfsense_config.subp.subp"


def canonical(xml_bytes: bytes) -> bytes:
    """Whitespace- and CDATA-insensitive form, which is how pfSense's own
    parser (XML_OPTION_SKIP_WHITE) sees the file."""
    parser = etree.XMLParser(remove_blank_text=True, strip_cdata=True)
    root = etree.fromstring(xml_bytes, parser)
    for el in root.iter():
        if el.text is not None and not el.text.strip():
            el.text = None
        el.tail = None
    return etree.tostring(root, method="c14n")


@pytest.fixture
def config_path(tmp_path):
    path = tmp_path / "config.xml"
    shutil.copy(FACTORY, path)
    return str(path)


@pytest.fixture(autouse=True)
def reset_backup_flag(monkeypatch):
    monkeypatch.setattr(pfsense_config, "_backed_up_this_process", False)


class TestRead:
    def test_get_text(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        assert cfg.get_text("system/hostname") == "pfSense"
        assert cfg.get_text("interfaces/wan/blockpriv") == ""
        assert cfg.get_text("system/nope") is None
        assert cfg.get_text("system/nope", "x") == "x"

    def test_unreadable_file_raises(self, tmp_path):
        bad = tmp_path / "config.xml"
        bad.write_text("<pfsense><system>")
        with pytest.raises(PfSenseConfigError):
            PfSenseConfig("t", path=str(bad))
        with pytest.raises(PfSenseConfigError):
            PfSenseConfig("t", path=str(tmp_path / "missing.xml"))


class TestRoundTrip:
    def test_noop_serialize_is_semantically_identical(self, config_path):
        original = open(config_path, "rb").read()
        cfg = PfSenseConfig("t", path=config_path)
        assert canonical(cfg.serialize()) == canonical(original)

    def test_noop_keeps_cdata_sections(self, config_path):
        original = open(config_path, "rb").read()
        cfg = PfSenseConfig("t", path=config_path)
        assert cfg.serialize().count(b"<![CDATA[") == original.count(
            b"<![CDATA["
        )

    def test_noop_session_does_not_commit(self, config_path):
        with mock.patch(M_SUBP) as m_subp:
            with PfSenseConfig("t", path=config_path) as cfg:
                cfg.get_text("system/hostname")
        m_subp.assert_not_called()


class TestEdit:
    def test_set_text_changes_only_target(self, config_path):
        original = open(config_path, "rb").read()
        cfg = PfSenseConfig("t", path=config_path)
        assert cfg.set_text("system/hostname", "fw1") is True
        assert cfg.dirty
        # Put the old value back in a copy and compare with the original:
        # nothing else may have moved.
        edited = etree.fromstring(cfg.serialize())
        edited.find("system/hostname").text = "pfSense"
        assert canonical(etree.tostring(edited)) == canonical(original)

    def test_set_same_value_is_not_dirty(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        assert cfg.set_text("system/hostname", "pfSense") is False
        assert not cfg.dirty

    def test_set_text_creates_missing_elements(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        cfg.set_text("system/a/b", "c")
        assert cfg.get_text("system/a/b") == "c"

    def test_set_child_text_and_remove_child(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        lan = cfg.find("interfaces/lan")
        cfg.set_child_text(lan, "descr", "DMZ_NET_1")
        assert cfg.get_text("interfaces/lan/descr") == "DMZ_NET_1"
        assert cfg.remove_child(lan, "descr") is True
        assert cfg.find("interfaces/lan/descr") is None
        assert cfg.remove_child(lan, "descr") is False

    def test_append_builds_nested_and_repeated_children(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        el = cfg.append(
            "system",
            "user",
            {"name": "ansible", "priv": ["a", "b"], "x": {"y": "z"}},
        )
        assert el.find("name").text == "ansible"
        assert [p.text for p in el.findall("priv")] == ["a", "b"]
        assert el.find("x/y").text == "z"
        assert cfg.findall("system/user")[-1] is el
        # A new element is indented like its siblings.
        assert b"\n\t\t<user>\n\t\t\t<name>ansible</name>" in cfg.serialize()

    def test_append_to_empty_parent(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        cfg.append("staticroutes", "route", {"network": "10.0.0.0/8"})
        assert cfg.get_text("staticroutes/route/network") == "10.0.0.0/8"

    def test_remove(self, config_path):
        cfg = PfSenseConfig("t", path=config_path)
        cfg.remove(cfg.find("interfaces/lan"))
        assert cfg.find("interfaces/lan") is None
        with pytest.raises(PfSenseConfigError):
            cfg.remove(cfg.root)


class TestCommit:
    def _commit(self, config_path, **kw):
        seen = {}

        def fake_subp(args, data=None, capture=None):
            seen["args"] = args
            seen["script"] = open(args[2]).read()
            seen["tmp"] = open(args[4], "rb").read()
            return ("", "")

        with mock.patch(M_SUBP, side_effect=fake_subp):
            with PfSenseConfig(
                "cloud-init: test", path=config_path, **kw
            ) as cfg:
                cfg.set_text("system/hostname", "fw1")
        return seen

    def test_commit_runs_write_config_with_edited_tree(self, config_path):
        seen = self._commit(config_path)
        php, dash_f, script, dashdash, tmp, desc, backup = seen["args"]
        assert (php, dash_f, dashdash, desc, backup) == (
            "php",
            "-f",
            "--",
            "cloud-init: test",
            "1",
        )
        assert "write_config($desc, $backup, true)" in seen["script"]
        assert not os.path.exists(script)
        assert os.path.dirname(tmp) == os.path.dirname(config_path)
        assert not os.path.exists(tmp)
        assert b"<hostname>fw1</hostname>" in seen["tmp"]
        # The real file is untouched: pfSense's write_config() owns the write.
        assert (
            b"<hostname>pfSense</hostname>" in open(config_path, "rb").read()
        )

    def test_backup_only_on_first_commit_per_process(self, config_path):
        assert self._commit(config_path)["args"][6] == "1"
        assert self._commit(config_path)["args"][6] == "0"
        assert self._commit(config_path, backup=True)["args"][6] == "1"

    def test_exception_in_block_skips_commit(self, config_path):
        with mock.patch(M_SUBP) as m_subp:
            with pytest.raises(RuntimeError):
                with PfSenseConfig("t", path=config_path) as cfg:
                    cfg.set_text("system/hostname", "fw1")
                    raise RuntimeError("boom")
        m_subp.assert_not_called()

    def test_commit_failure_raises_and_cleans_up(self, config_path):
        err = subp.ProcessExecutionError(exit_code=2, stderr="rejected")
        with mock.patch(M_SUBP, side_effect=err):
            with pytest.raises(PfSenseConfigError, match="write_config"):
                with PfSenseConfig("t", path=config_path) as cfg:
                    cfg.set_text("system/hostname", "fw1")
        leftovers = [
            f
            for f in os.listdir(os.path.dirname(config_path))
            if f.startswith(".cloud-init-")
        ]
        assert leftovers == []
        assert pfsense_config._backed_up_this_process is False


class TestPhpHelpers:
    def test_run_php_passes_stdin_and_removes_script(self):
        seen = {}

        def fake_subp(args, data=None, capture=None):
            seen["args"], seen["data"] = args, data
            seen["script"] = open(args[2]).read()
            return ("out", "")

        with mock.patch(M_SUBP, side_effect=fake_subp):
            out = pfsense_config.run_php("<?php echo 1;", ["a"], data="s3cret")
        assert out == "out"
        assert seen["args"][:2] == ["php", "-f"]
        assert seen["args"][3:] == ["--", "a"]
        assert seen["data"] == "s3cret"
        assert "s3cret" not in seen["args"]
        assert seen["script"] == "<?php echo 1;"
        assert not os.path.exists(seen["args"][2])

    def test_php_result_skips_boot_progress_dots(self):
        out = "....\n" + pfsense_config.RESULT_MARKER + '{"a": 1}\n'
        assert pfsense_config.php_result(out) == {"a": 1}
        with pytest.raises(PfSenseConfigError):
            pfsense_config.php_result("...")

    def test_php_apply_reparses_config_then_calls(self):
        captured = {}

        def fake_run_php(script, args=(), data=None):
            captured["script"] = script
            return ""

        with mock.patch.object(pfsense_config, "run_php", fake_run_php):
            pfsense_config.php_apply("local_reset_accounts();", ["auth.inc"])
        script = captured["script"]
        assert script.index("config.inc") < script.index("auth.inc")
        assert "$config = parse_config(true);" in script
        assert script.rstrip().endswith("local_reset_accounts();")
