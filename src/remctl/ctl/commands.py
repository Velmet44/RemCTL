from __future__ import annotations

import asyncio
import base64
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from remctl.config import load_ctl_config, load_known_nodes, save_ctl_config, save_known_nodes
from remctl.ctl.client import RemCtlClient
from remctl.discovery import DISCOVERY_PORT, DiscoveryProtocol, PeerEntry
from remctl.protocol import CommandType

console = Console()
err_console = Console(stderr=True)


def _get_node_address(target: str) -> tuple:
    nodes = load_known_nodes()
    for fp, peer in nodes.items():
        if target == fp or target == peer.hostname or target == peer.address or target == peer.name:
            return (peer.address or "127.0.0.1", peer.port or 8765)
    try:
        return (target, 8765)
    except Exception:
        err_console.print(f"[red]Unknown node: {target}[/red]")
        sys.exit(1)


def _resolve_target(node: str | None) -> str:
    if node:
        return node
    cfg = load_ctl_config()
    if cfg.active_node:
        return cfg.active_node
    err_console.print(
        "[red]No active node.[/red] Run [cyan]remctl ctl connect <name>[/cyan] first, "
        "or pass [cyan]--node <name>[/cyan]."
    )
    sys.exit(1)


async def _scan_nodes(timeout: float = 5.0) -> list[PeerEntry]:
    peer_table: dict[str, PeerEntry] = {}
    transport, protocol = await asyncio.get_event_loop().create_datagram_endpoint(
        lambda: DiscoveryProtocol(peer_table),
        local_addr=("0.0.0.0", DISCOVERY_PORT),
        allow_broadcast=True,
    )
    try:
        await asyncio.sleep(timeout)
    finally:
        transport.close()
    return list(peer_table.values())


def cmd_scan(timeout: float = 5.0) -> None:
    async def _run(timeout: float) -> None:
        peers = await _scan_nodes(timeout)
        if not peers:
            console.print("[yellow]No nodes discovered. Is a remctl node running?[/yellow]")
            return
        table = Table(title="Discovered Nodes")
        table.add_column("Name", style="cyan")
        table.add_column("OS", style="green")
        table.add_column("Address", style="blue")
        table.add_column("Fingerprint", style="yellow")
        for p in peers:
            table.add_row(p.display_name, p.os, p.address, p.fingerprint)
        console.print(table)
    asyncio.run(_run(timeout))


def cmd_connect(name: str, timeout: float = 5.0) -> None:
    async def _run(name: str, timeout: float) -> None:
        peers = await _scan_nodes(timeout)
        matches = [p for p in peers if p.display_name == name or p.fingerprint == name or p.address == name]
        if not matches:
            err_console.print(f"[red]Node '{name}' not found. Run [cyan]remctl ctl scan[/cyan] first.[/red]")
            sys.exit(1)
        if len(matches) > 1:
            err_console.print(f"[red]Multiple nodes match '{name}'. Use the fingerprint instead:[/red]")
            for m in matches:
                err_console.print(f"  {m.fingerprint}  ({m.display_name} @ {m.address})")
            sys.exit(1)
        entry = matches[0]
        client = RemCtlClient(entry.address, entry.port)
        try:
            await client.connect()
        except PermissionError as e:
            err_console.print(f"[red]{e}[/red]")
            sys.exit(1)
        except Exception as e:
            err_console.print(f"[red]Connection failed: {e}[/red]")
            sys.exit(1)
        finally:
            await client.close()

        from remctl.config import KnownPeer, save_known_nodes
        nodes = load_known_nodes()
        nodes[entry.fingerprint] = KnownPeer(
            fingerprint=entry.fingerprint,
            pubkey_hex="",
            hostname=entry.hostname,
            address=entry.address,
            port=entry.port,
            tier="standard",
            name=entry.display_name,
        )
        save_known_nodes(nodes)
        cfg = load_ctl_config()
        cfg.active_node = entry.display_name
        save_ctl_config(cfg)
        console.print(f"[green]Connected to {entry.display_name}[/green] (fingerprint {entry.fingerprint})")

    asyncio.run(_run(name, timeout))


def cmd_forget(name: str) -> None:
    nodes = load_known_nodes()
    removed = [fp for fp, peer in nodes.items() if peer.display_name == name or fp == name or peer.address == name]
    if not removed:
        err_console.print(f"[yellow]No paired node matches '{name}'.[/yellow]")
        return
    removed_names = {nodes[fp].display_name for fp in removed}
    for fp in removed:
        del nodes[fp]
    save_known_nodes(nodes)
    cfg = load_ctl_config()
    if cfg.active_node in removed_names or cfg.active_node in removed:
        cfg.active_node = ""
        save_ctl_config(cfg)
    console.print(f"[green]Forgot {len(removed)} node(s).[/green]")


def cmd_nodes() -> None:
    nodes = load_known_nodes()
    cfg = load_ctl_config()
    if not nodes:
        console.print("[yellow]No paired nodes. Run [cyan]remctl ctl connect <name>[/cyan].[/yellow]")
        return
    table = Table(title="Paired Nodes")
    table.add_column("Name", style="cyan")
    table.add_column("Address", style="blue")
    table.add_column("Tier", style="green")
    table.add_column("Active", style="magenta")
    for fp, peer in nodes.items():
        active = "★" if cfg.active_node and (cfg.active_node == peer.display_name or cfg.active_node == fp) else ""
        table.add_row(peer.display_name, peer.address, peer.tier, active)
    console.print(table)


ACTION_CATALOG: list[tuple[str, str, str]] = [
    ("lock", "Lock the workstation", "standard"),
    ("shutdown", "Shut down (use --delay seconds)", "standard"),
    ("restart", "Restart (use --delay seconds)", "standard"),
    ("sleep", "Suspend / sleep", "standard"),
    ("logout", "Log out current user", "standard"),
    ("closefocused", "Close the active window", "standard"),
    ("cancel", "Cancel a pending shutdown/restart", "standard"),
    ("status", "CPU / memory / disk / uptime", "observe"),
    ("screenshot", "Capture screenshot (-o out.png)", "observe"),
    ("push", "Push a file (src remote)", "standard"),
    ("pull", "Pull a file (remote out)", "standard"),
    ("exec", "Run a shell command (also: shell)", "full"),
]


def cmd_actions_list() -> None:
    table = Table(title="Available Actions")
    table.add_column("Action", style="cyan")
    table.add_column("Description", style="white")
    table.add_column("Min tier", style="yellow")
    for name, desc, tier in ACTION_CATALOG:
        table.add_row(name, desc, tier)
    console.print(table)


async def _run_command(target: str, cmd: CommandType, args: dict | None = None, raw: bool = False):
    host, port = _get_node_address(target)
    client = RemCtlClient(host, port)
    try:
        await client.connect()
    except Exception as e:
        err_console.print(f"[red]Connection failed: {e}[/red]")
        sys.exit(1)

    try:
        async for chunk in client.send_command(cmd, args or {}):
            if raw:
                print(json.dumps(chunk))
            else:
                _display_chunk(chunk, cmd)
            if chunk["type"] == "error":
                sys.exit(1)
            if chunk["type"] == "exit" and chunk["data"] != 0:
                sys.exit(chunk["data"] or 1)
    except Exception as e:
        err_console.print(f"[red]Command failed: {e}[/red]")
        sys.exit(1)
    finally:
        await client.close()


def _display_chunk(chunk: dict, cmd: str) -> None:
    ctype = chunk["type"]
    data = chunk["data"]
    if ctype == "stdout":
        console.print(data)
    elif ctype == "stderr":
        err_console.print(f"[red]{data}[/red]")
    elif ctype == "result":
        if cmd == "screenshot" and isinstance(data, str) and len(data) > 100:
            console.print("[green]Screenshot captured[/green]")
        elif isinstance(data, dict):
            _display_status(data)
        elif isinstance(data, str):
            console.print(f"[green]{data}[/green]")
        else:
            console.print(data)
    elif ctype == "error":
        err_console.print(f"[red]Error: {data}[/red]")
    elif ctype == "exit":
        if data == 0:
            console.print("[dim]Completed successfully[/dim]")
        else:
            err_console.print(f"[red]Exit code: {data}[/red]")


def _display_status(data: dict) -> None:
    table = Table(show_header=False, box=None)
    table.add_column("Key", style="cyan")
    table.add_column("Value", style="white")
    for k, v in data.items():
        if k in ("cpu_percent", "memory_percent", "disk_percent"):
            v = f"{v}%"
        elif k in ("memory_total", "memory_used", "disk_total", "disk_used"):
            v = f"{v / (1024**3):.1f} GB"
        elif k == "uptime_seconds":
            v = f"{v // 3600}h {(v % 3600) // 60}m"
        table.add_row(k.replace("_", " ").title(), str(v))
    console.print(table)


def cmd_discover():
    async def _discover():
        peer_table = {}
        transport, protocol = await asyncio.get_event_loop().create_datagram_endpoint(
            lambda: DiscoveryProtocol(peer_table),
            local_addr=("0.0.0.0", DISCOVERY_PORT),
            allow_broadcast=True,
        )
        console.print("[yellow]Discovering nodes on LAN... (press Ctrl+C to stop)[/yellow]")
        try:
            await asyncio.sleep(5)
        except KeyboardInterrupt:
            pass
        finally:
            transport.close()
        if not peer_table:
            console.print("[yellow]No nodes discovered[/yellow]")
            return
        table = Table(title="Discovered Nodes")
        table.add_column("Hostname", style="cyan")
        table.add_column("OS", style="green")
        table.add_column("Fingerprint", style="yellow")
        table.add_column("Address", style="blue")
        for entry in peer_table.values():
            table.add_row(entry.hostname, entry.os, entry.fingerprint, entry.address)
        console.print(table)
    asyncio.run(_discover())


def cmd_lock(target: str):
    asyncio.run(_run_command(target, "lock"))


def cmd_shutdown(target: str, delay: int = 0, force: bool = False):
    args = {"delay": delay, "force": force}
    asyncio.run(_run_command(target, "shutdown", args))


def cmd_restart(target: str, delay: int = 0):
    asyncio.run(_run_command(target, "restart", {"delay": delay}))


def cmd_sleep(target: str):
    asyncio.run(_run_command(target, "sleep"))


def cmd_logout(target: str):
    asyncio.run(_run_command(target, "logout"))


def cmd_closefocused(target: str):
    asyncio.run(_run_command(target, "closefocused"))


def cmd_cancel(target: str):
    asyncio.run(_run_command(target, "cancel"))


def cmd_status(target: str):
    asyncio.run(_run_command(target, "status"))


def cmd_screenshot(target: str, output: str | None = None):
    async def _screenshot():
        client = RemCtlClient(*_get_node_address(target))
        await client.connect()
        result_data = None
        async for chunk in client.send_command("screenshot"):
            if chunk["type"] == "result" and isinstance(chunk["data"], str) and len(chunk["data"]) > 100:
                result_data = chunk["data"]
            elif chunk["type"] == "error":
                err_console.print(f"[red]Error: {chunk['data']}[/red]")
                sys.exit(1)
        await client.close()
        if result_data:
            png_bytes = base64.b64decode(result_data)
            out_path = Path(output or "screenshot.png")
            out_path.write_bytes(png_bytes)
            console.print(f"[green]Screenshot saved to {out_path}[/green]")
    asyncio.run(_screenshot())


def cmd_exec(target: str, command: str, timeout: int = 60):
    asyncio.run(_run_command(target, "exec", {"command": command, "timeout": timeout}))


def cmd_push(target: str, source: str, dest: str):
    src_path = Path(source)
    if not src_path.exists():
        err_console.print(f"[red]Source file not found: {source}[/red]")
        sys.exit(1)
    file_data = src_path.read_bytes()
    args = {
        "dest": dest,
        "total_size": len(file_data),
        "data": base64.b64encode(file_data).decode("ascii"),
    }
    asyncio.run(_run_command(target, "push", args))


def cmd_pull(target: str, remote_path: str, output: str | None = None):
    async def _pull():
        client = RemCtlClient(*_get_node_address(target))
        await client.connect()
        result_data = None
        filename = None
        async for chunk in client.send_command("pull", {"remote_path": remote_path}):
            if chunk["type"] == "result" and isinstance(chunk["data"], str) and len(chunk["data"]) > 100:
                result_data = chunk["data"]
            elif chunk["type"] == "result" and isinstance(chunk["data"], dict):
                filename = chunk["data"].get("filename", "downloaded")
            elif chunk["type"] == "error":
                err_console.print(f"[red]Error: {chunk['data']}[/red]")
                sys.exit(1)
        await client.close()
        if result_data:
            file_bytes = base64.b64decode(result_data)
            out_path = Path(output or filename or "downloaded")
            out_path.write_bytes(file_bytes)
            console.print(f"[green]Downloaded to {out_path} ({len(file_bytes)} bytes)[/green]")
    asyncio.run(_pull())


def cmd_known_nodes():
    nodes = load_known_nodes()
    if not nodes:
        console.print("[yellow]No paired nodes[/yellow]")
        return
    table = Table(title="Paired Nodes")
    table.add_column("Fingerprint", style="yellow")
    table.add_column("Hostname", style="cyan")
    table.add_column("Address", style="blue")
    table.add_column("Tier", style="green")
    for fp, peer in nodes.items():
        table.add_row(fp, peer.hostname, peer.address, peer.tier or "standard")
    console.print(table)
