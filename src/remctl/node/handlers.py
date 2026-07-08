from __future__ import annotations

import asyncio
import base64
from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

from remctl.audit import log_command
from remctl.config import get_controller_tier
from remctl.platform import get_impl
from remctl.protocol import Command


class CommandHandler:
    def __init__(self, source_fingerprint: str) -> None:
        self.source = source_fingerprint
        self._impl = get_impl()

    def _check_tier(self, required: str) -> bool:
        tier = get_controller_tier(self.source)
        levels = {"observe": 0, "standard": 1, "full": 2}
        return levels.get(tier, -1) >= levels.get(required, 0)

    async def handle(self, cmd: Command) -> AsyncGenerator[dict[str, Any], None]:
        try:
            async for chunk in self._dispatch(cmd):
                yield chunk
        except PermissionError as e:
            log_command(self.source, cmd.cmd, cmd.args, "rejected", str(e))
            yield {"seq": cmd.seq, "type": "error", "data": str(e)}
        except NotImplementedError as e:
            log_command(self.source, cmd.cmd, cmd.args, "error", str(e))
            yield {"seq": cmd.seq, "type": "error", "data": str(e)}
        except Exception as e:
            log_command(self.source, cmd.cmd, cmd.args, "error", str(e))
            yield {"seq": cmd.seq, "type": "error", "data": str(e)}

    async def _dispatch(self, cmd: Command) -> AsyncGenerator[dict[str, Any], None]:
        impl = self._impl
        args = cmd.args

        if cmd.cmd == "lock":
            if not self._check_tier("standard"):
                raise PermissionError("tier 'observe' cannot execute lock")
            await impl.lock()
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": "ok"}

        elif cmd.cmd == "shutdown":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for shutdown")
            delay = args.get("delay", 0)
            await impl.shutdown(delay)
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": f"shutdown scheduled in {delay}s"}

        elif cmd.cmd == "restart":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for restart")
            delay = args.get("delay", 0)
            await impl.restart(delay)
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": f"restart scheduled in {delay}s"}

        elif cmd.cmd == "sleep":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for sleep")
            await impl.sleep()
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": "ok"}

        elif cmd.cmd == "logout":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for logout")
            await impl.logout()
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": "ok"}

        elif cmd.cmd == "closefocused":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for closefocused")
            await impl.closefocused()
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": "ok"}

        elif cmd.cmd == "cancel":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for cancel")
            await impl.cancel_shutdown()
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": "ok"}

        elif cmd.cmd == "exec":
            if not self._check_tier("full"):
                raise PermissionError("tier must be 'full' for exec")
            command = args.get("command", "")
            timeout = args.get("timeout", 60)
            log_command(self.source, cmd.cmd, args, "accepted")
            async for chunk in self._exec_command(cmd.seq, command, timeout):
                yield chunk

        elif cmd.cmd == "screenshot":
            if not self._check_tier("observe"):
                raise PermissionError("tier not high enough for screenshot")
            png = await impl.screenshot()
            log_command(self.source, cmd.cmd, args, "accepted")
            b64 = base64.b64encode(png).decode("ascii")
            yield {"seq": cmd.seq, "type": "result", "data": b64}

        elif cmd.cmd == "status":
            if not self._check_tier("observe"):
                raise PermissionError("tier not high enough for status")
            status = await impl.get_status()
            log_command(self.source, cmd.cmd, args, "accepted")
            yield {"seq": cmd.seq, "type": "result", "data": status}

        elif cmd.cmd == "push":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for push")
            log_command(self.source, cmd.cmd, args, "accepted")
            async for chunk in self._handle_push(cmd.seq, args):
                yield chunk

        elif cmd.cmd == "pull":
            if not self._check_tier("standard"):
                raise PermissionError("tier not high enough for pull")
            remote_path = args.get("remote_path", "")
            log_command(self.source, cmd.cmd, args, "accepted")
            async for chunk in self._handle_pull(cmd.seq, remote_path):
                yield chunk

        else:
            raise ValueError(f"unknown command: {cmd.cmd}")

    async def _exec_command(
        self, seq: int, command: str, timeout: int
    ) -> AsyncGenerator[dict[str, Any], None]:
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            async def read_stream(stream, chunk_type):
                while True:
                    line = await stream.readline()
                    if not line:
                        break
                    yield {"seq": seq, "type": chunk_type, "data": line.decode("utf-8", errors="replace").rstrip("\n")}

            async with asyncio.timeout(timeout):
                stdout_task = asyncio.create_task(self._collect(read_stream(proc.stdout, "stdout")))
                stderr_task = asyncio.create_task(self._collect(read_stream(proc.stderr, "stderr")))
                await proc.wait()
                stdout_chunks = await stdout_task
                stderr_chunks = await stderr_task
                for c in stdout_chunks + stderr_chunks:
                    yield c
                yield {"seq": seq, "type": "exit", "data": proc.returncode}
        except asyncio.TimeoutError:
            proc.kill()
            yield {"seq": seq, "type": "error", "data": f"command timed out after {timeout}s"}
            yield {"seq": seq, "type": "exit", "data": -1}

    async def _collect(self, gen: AsyncGenerator) -> list:
        return [item async for item in gen]

    async def _handle_push(self, seq: int, args: dict) -> AsyncGenerator[dict[str, Any], None]:
        dest = args.get("dest", "")
        file_data_b64 = args.get("data", "")
        if not dest or not file_data_b64:
            yield {"seq": seq, "type": "error", "data": "push requires dest and data"}
            return
        try:
            file_data = base64.b64decode(file_data_b64)
            dest_path = Path(dest)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_bytes(file_data)
            yield {"seq": seq, "type": "result", "data": f"pushed {len(file_data)} bytes to {dest}"}
        except Exception as e:
            yield {"seq": seq, "type": "error", "data": f"push failed: {e}"}

    async def _handle_pull(self, seq: int, remote_path: str) -> AsyncGenerator[dict[str, Any], None]:
        if not remote_path:
            yield {"seq": seq, "type": "error", "data": "pull requires remote_path"}
            return
        try:
            path = Path(remote_path)
            if not path.exists():
                yield {"seq": seq, "type": "error", "data": f"file not found: {remote_path}"}
                return
            file_data = path.read_bytes()
            b64 = base64.b64encode(file_data).decode("ascii")
            yield {"seq": seq, "type": "result", "data": b64}
            yield {"seq": seq, "type": "result", "data": {"filename": path.name, "size": len(file_data)}}
        except Exception as e:
            yield {"seq": seq, "type": "error", "data": f"pull failed: {e}"}
