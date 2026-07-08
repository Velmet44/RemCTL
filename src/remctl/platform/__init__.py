from __future__ import annotations

import sys

from remctl.platform.base import PlatformCommands

_impl: PlatformCommands | None = None


def get_impl() -> PlatformCommands:
    global _impl
    if _impl is not None:
        return _impl
    if sys.platform == "win32":
        from remctl.platform.windows import WindowsCommands
        _impl = WindowsCommands()
    elif sys.platform == "linux":
        from remctl.platform.linux import LinuxCommands
        _impl = LinuxCommands()
    elif sys.platform == "darwin":
        from remctl.platform.macos import MacOSCommands
        _impl = MacOSCommands()
    else:
        raise NotImplementedError(f"unsupported platform: {sys.platform}")
    return _impl
