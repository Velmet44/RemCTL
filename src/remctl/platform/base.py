from __future__ import annotations

import abc


class PlatformCommands(abc.ABC):
    @abc.abstractmethod
    async def lock(self) -> None:
        ...

    @abc.abstractmethod
    async def shutdown(self, delay: int = 0) -> None:
        ...

    @abc.abstractmethod
    async def restart(self, delay: int = 0) -> None:
        ...

    @abc.abstractmethod
    async def sleep(self) -> None:
        ...

    @abc.abstractmethod
    async def logout(self) -> None:
        ...

    @abc.abstractmethod
    async def closefocused(self) -> None:
        ...

    @abc.abstractmethod
    async def cancel_shutdown(self) -> None:
        ...

    @abc.abstractmethod
    async def screenshot(self) -> bytes:
        ...

    @abc.abstractmethod
    async def get_status(self) -> dict:
        ...

    @abc.abstractmethod
    async def get_hostname(self) -> str:
        ...
