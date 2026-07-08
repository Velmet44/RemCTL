from __future__ import annotations

import pytest

from remctl.config import (
    CtlConfig,
    NodeConfig,
    get_controller_tier,
    load_ctl_config,
    save_ctl_config,
    save_node_config,
)
from remctl.crypto import SecureChannel
from remctl.discovery import make_beacon, parse_beacon
from remctl.node.daemon import NodeDaemon


class TestConfigDefaults:
    def test_node_config_defaults(self):
        cfg = NodeConfig()
        assert cfg.node_name == ""
        assert cfg.acceptance_mode == "ask-new"
        assert cfg.default_tier == "standard"

    def test_controller_tier_falls_back_to_default(self, tmp_path, monkeypatch):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        cfg = NodeConfig(node_name="n1", acceptance_mode="auto", default_tier="full")
        save_node_config(cfg)
        assert get_controller_tier("unknown-fp") == "full"

    def test_ctl_config_active_node(self, tmp_path, monkeypatch):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        cfg = CtlConfig()
        assert cfg.active_node == ""
        cfg.active_node = "mynode"
        save_ctl_config(cfg)
        assert load_ctl_config().active_node == "mynode"


class TestBeaconName:
    def test_beacon_roundtrip_with_name(self):
        data = make_beacon("host", "Windows 10", "aa:bb:cc", 8765, name="livingroom-pc")
        entry = parse_beacon(data, "192.168.1.50")
        assert entry is not None
        assert entry.name == "livingroom-pc"
        assert entry.display_name == "livingroom-pc"
        assert entry.fingerprint == "aa:bb:cc"
        assert entry.address == "192.168.1.50"

    def test_beacon_without_name_uses_hostname(self):
        data = make_beacon("host", "Linux", "ff:ee", 8765)
        entry = parse_beacon(data, "10.0.0.5")
        assert entry is not None
        assert entry.name == ""
        assert entry.display_name == "host"


class TestAcceptanceModes:
    @pytest.fixture
    def daemon(self, tmp_path, monkeypatch):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        d = NodeDaemon()
        d._channel = SecureChannel(b"\x00" * 32)
        return d

    @pytest.mark.asyncio
    async def test_auto_accept_adds_controller(self, daemon, tmp_path, monkeypatch):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        save_node_config(NodeConfig(node_name="n", acceptance_mode="auto", default_tier="full"))
        from unittest.mock import MagicMock
        writer = MagicMock()
        allowed = await daemon._check_acceptance("fp:auto", writer, known=False)
        assert allowed is True
        from remctl.config import load_known_controllers
        assert "fp:auto" in load_known_controllers()

    @pytest.mark.asyncio
    async def test_ask_mode_approves_on_yes(self, daemon, tmp_path, monkeypatch, mocker):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        save_node_config(NodeConfig(node_name="n", acceptance_mode="ask-new", default_tier="standard"))
        monkeypatch.setattr("sys.stdin", __import__("sys").stdin)
        mocker.patch.object(__import__("sys").stdin, "isatty", return_value=True)
        mocker.patch("builtins.input", return_value="y")
        from unittest.mock import MagicMock
        writer = MagicMock()
        allowed = await daemon._check_acceptance("fp:ask", writer, known=False)
        assert allowed is True
        from remctl.config import load_known_controllers
        assert "fp:ask" in load_known_controllers()

    @pytest.mark.asyncio
    async def test_ask_mode_denies_on_no(self, daemon, tmp_path, monkeypatch, mocker):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        save_node_config(NodeConfig(node_name="n", acceptance_mode="ask-new", default_tier="standard"))
        mocker.patch.object(__import__("sys").stdin, "isatty", return_value=True)
        mocker.patch("builtins.input", return_value="n")
        from unittest.mock import MagicMock
        writer = MagicMock()
        allowed = await daemon._check_acceptance("fp:deny", writer, known=False)
        assert allowed is False
        from remctl.config import load_known_controllers
        assert "fp:deny" not in load_known_controllers()

    @pytest.mark.asyncio
    async def test_ask_mode_no_tty_denies(self, daemon, tmp_path, monkeypatch, mocker):
        monkeypatch.setattr("remctl.config.CONFIG_DIR", tmp_path)
        save_node_config(NodeConfig(node_name="n", acceptance_mode="ask-new", default_tier="standard"))
        mocker.patch.object(__import__("sys").stdin, "isatty", return_value=False)
        from unittest.mock import MagicMock
        writer = MagicMock()
        allowed = await daemon._check_acceptance("fp:notty", writer, known=False)
        assert allowed is False
