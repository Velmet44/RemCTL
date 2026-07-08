from __future__ import annotations

from remctl.platform.base import PlatformCommands


class MacOSCommands(PlatformCommands):
    async def lock(self) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def shutdown(self, delay: int = 0) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def restart(self, delay: int = 0) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def sleep(self) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def logout(self) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def closefocused(self) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def cancel_shutdown(self) -> None:
        raise NotImplementedError("macOS support is not yet implemented")

    async def screenshot(self) -> bytes:
        raise NotImplementedError("macOS support is not yet implemented")

    async def get_status(self) -> dict:
        raise NotImplementedError("macOS support is not yet implemented")

    async def get_hostname(self) -> str:
        raise NotImplementedError("macOS support is not yet implemented")
