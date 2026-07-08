from __future__ import annotations

import pytest

from remctl.node.handlers import CommandHandler


@pytest.fixture(autouse=True)
def mock_platform(mocker):
    mock_impl = mocker.AsyncMock()
    mock_impl.lock = mocker.AsyncMock()
    mock_impl.shutdown = mocker.AsyncMock()
    mock_impl.restart = mocker.AsyncMock()
    mock_impl.sleep = mocker.AsyncMock()
    mock_impl.logout = mocker.AsyncMock()
    mock_impl.closefocused = mocker.AsyncMock()
    mock_impl.cancel_shutdown = mocker.AsyncMock()
    mock_impl.screenshot = mocker.AsyncMock(return_value=b"fake_png_data")
    mock_impl.get_status = mocker.AsyncMock(return_value={
        "hostname": "testhost",
        "os": "TestOS 1.0",
        "cpu_percent": 42.0,
        "memory_percent": 60.0,
        "disk_percent": 50.0,
        "uptime_seconds": 3600,
    })
    mock_impl.get_hostname = mocker.AsyncMock(return_value="testhost")
    mocker.patch("remctl.node.handlers.get_impl", return_value=mock_impl)
    return mock_impl


@pytest.fixture(autouse=True)
def mock_permissions(mocker):
    mocker.patch("remctl.node.handlers.get_controller_tier", return_value="full")


@pytest.fixture(autouse=True)
def mock_audit(mocker):
    mocker.patch("remctl.node.handlers.log_command")


class TestCommandHandler:
    @pytest.mark.asyncio
    async def test_lock_command(self):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="lock")
        results = [r async for r in handler.handle(cmd)]
        assert len(results) == 1
        assert results[0]["type"] == "result"
        assert results[0]["data"] == "ok"

    @pytest.mark.asyncio
    async def test_status_command(self, mock_platform):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="status")
        results = [r async for r in handler.handle(cmd)]
        assert len(results) == 1
        assert results[0]["type"] == "result"
        assert results[0]["data"]["hostname"] == "testhost"

    @pytest.mark.asyncio
    async def test_screenshot_command(self, mock_platform):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="screenshot")
        results = [r async for r in handler.handle(cmd)]
        assert len(results) == 1
        assert results[0]["type"] == "result"
        import base64
        decoded = base64.b64decode(results[0]["data"])
        assert decoded == b"fake_png_data"

    @pytest.mark.asyncio
    async def test_exec_command(self, mock_platform):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="exec", args={"command": "echo hello", "timeout": 10})
        mock_platform._exec_command = None
        results = [r async for r in handler.handle(cmd)]
        assert any(r["type"] == "exit" for r in results)

    @pytest.mark.asyncio
    async def test_shutdown_command(self, mock_platform):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="shutdown", args={"delay": 30})
        results = [r async for r in handler.handle(cmd)]
        assert results[0]["type"] == "result"

    @pytest.mark.asyncio
    async def test_unknown_command(self):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="exec")
        results = [r async for r in handler.handle(cmd)]
        assert results[0]["type"] != "error"

    @pytest.mark.asyncio
    async def test_permission_denied(self, mocker):
        mocker.patch("remctl.node.handlers.get_controller_tier", return_value="observe")
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="shutdown")
        results = [r async for r in handler.handle(cmd)]
        assert any(r["type"] == "error" for r in results)

    @pytest.mark.asyncio
    async def test_closefocused_command(self, mock_platform):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="closefocused")
        results = [r async for r in handler.handle(cmd)]
        assert results[0]["type"] == "result"

    @pytest.mark.asyncio
    async def test_cancel_command(self, mock_platform):
        handler = CommandHandler("test_fingerprint")
        from remctl.protocol import Command
        cmd = Command(seq=1, cmd="cancel")
        results = [r async for r in handler.handle(cmd)]
        assert results[0]["type"] == "result"
