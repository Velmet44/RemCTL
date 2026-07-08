from __future__ import annotations

import asyncio
import platform
import time

import psutil

from remctl.platform.base import PlatformCommands


class LinuxCommands(PlatformCommands):
    async def lock(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            "loginctl", "lock-session",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def shutdown(self, delay: int = 0) -> None:
        delay_min = max(1, -(-delay // 60))
        proc = await asyncio.create_subprocess_exec(
            "shutdown", "-h", f"+{delay_min}",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def restart(self, delay: int = 0) -> None:
        delay_min = max(1, -(-delay // 60))
        proc = await asyncio.create_subprocess_exec(
            "shutdown", "-r", f"+{delay_min}",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def sleep(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            "systemctl", "suspend",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def logout(self) -> None:
        proc = await asyncio.create_subprocess_shell(
            "loginctl terminate-session $(loginctl | grep $(whoami) | awk '{print $1}')",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def closefocused(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            "xdotool", "getactivewindow", "windowclose",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await proc.wait()

    async def cancel_shutdown(self) -> None:
        proc = await asyncio.create_subprocess_exec(
            "shutdown", "-c",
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
