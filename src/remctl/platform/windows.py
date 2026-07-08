from __future__ import annotations

import asyncio
import ctypes
import platform
import time

import psutil

from remctl.platform.base import PlatformCommands


class WindowsCommands(PlatformCommands):
    async def lock(self) -> None:
        ctypes.windll.user32.LockWorkStation()

    async def shutdown(self, delay: int = 0) -> None:
        proc = await asyncio.create_subprocess_exec(
            "shutdown", "/s", "/t", str(delay),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def restart(self, delay: int = 0) -> None:
        proc = await asyncio.create_subprocess_exec(
            "shutdown", "/r", "/t", str(delay),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def sleep(self) -> None:
        ctypes.windll.powrprof.SetSuspendState(False, True, False)

    async def logout(self) -> None:
        ctypes.windll.user32.ExitWindowsEx(0, 0)

    async def closefocused(self) -> None:
        try:
            import win32con
            import win32gui
            hwnd = win32gui.GetForegroundWindow()
            win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
        except ImportError:
            user32 = ctypes.windll.user32
            hwnd = user32.GetForegroundWindow()
            user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE

    async def cancel_shutdown(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            "shutdown", "/a",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def screenshot(self) -> bytes:
        import mss
        with mss.mss() as sct:
            monitor = sct.monitors[1]
            sct_img = sct.grab(monitor)
            png_data = sct_img.png()  # type: ignore[attr-defined]
            return png_data

    async def get_status(self) -> dict:
        cpu_percent = psutil.cpu_percent(interval=0.5)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        uptime_seconds = int(time.time() - psutil.boot_time())
        return {
            "hostname": platform.node(),
            "os": f"{platform.system()} {platform.release()}",
            "cpu_percent": cpu_percent,
            "memory_total": mem.total,
            "memory_used": mem.used,
            "memory_percent": mem.percent,
            "disk_total": disk.total,
            "disk_used": disk.used,
            "disk_percent": disk.percent,
            "uptime_seconds": uptime_seconds,
        }

    async def get_hostname(self) -> str:
        return platform.node()
