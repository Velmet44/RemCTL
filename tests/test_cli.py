from __future__ import annotations

from typer.testing import CliRunner

from remctl.cli import app

runner = CliRunner()


class TestCLI:
    def test_help(self):
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "remctl" in result.stdout

    def test_version(self):
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0
        assert "remctl v" in result.stdout

    def test_node_help(self):
        result = runner.invoke(app, ["node", "--help"])
        assert result.exit_code == 0
        assert "start" in result.stdout

    def test_ctl_help(self):
        result = runner.invoke(app, ["ctl", "--help"])
        assert result.exit_code == 0
        assert "discover" in result.stdout

    def test_no_args_shows_help(self):
        result = runner.invoke(app, [])
        assert result.exit_code in (0, 2)

    def test_ctl_known_nodes_empty(self):
        result = runner.invoke(app, ["ctl", "known-nodes"])
        assert result.exit_code == 0

    def test_ctl_pair_show(self):
        result = runner.invoke(app, ["ctl", "pair-show"])
        assert result.exit_code == 0
        assert "fingerprint" in result.stdout.lower()
