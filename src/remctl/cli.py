from __future__ import annotations

import asyncio
import logging
import sys

import typer
from rich.console import Console

from remctl import __version__
from remctl.config import NodeConfig, load_node_config, save_node_config

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    name="remctl",
    help="Secure LAN-based remote PC control and administration",
    no_args_is_help=True,
)

node_app = typer.Typer(help="Node agent commands")
ctl_app = typer.Typer(help="Client/controller commands")
app.add_typer(node_app, name="node")
app.add_typer(ctl_app, name="ctl")


def _version_callback(value: bool):
    if value:
        console.print(f"remctl v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", "-V",
                                callback=_version_callback, help="Show version"),
    debug: bool = typer.Option(False, "--debug", help="Enable debug logging"),
):
    if debug:
        logging.basicConfig(level=logging.DEBUG, format="%(levelname)s %(name)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")


# ── node subcommands ──────────────────────────────────────────────


def _run_node_wizard(existing: NodeConfig | None = None) -> NodeConfig:
    console.print("[bold cyan]remctl node setup[/bold cyan]")
    default_name = existing.node_name if existing else __import__("platform").node()
    name = typer.prompt("Node name", default=default_name)

    admin_default = "y" if (existing and existing.default_tier == "full") else "n"
    allow_admin = typer.confirm(
        "Allow admin (exec/shell) commands from controllers?", default=(admin_default == "y")
    )
    default_tier = "full" if allow_admin else "standard"

    console.print("How should the node accept new controllers?")
    console.print("  [cyan]auto[/cyan]     - trust any controller that connects (easiest, least safe)")
    console.print("  [cyan]ask[/cyan]      - ask for approval on EVERY connection (most control)")
    console.print("  [cyan]ask-new[/cyan]  - ask only for controllers not seen before (recommended)")
    mode_default = existing.acceptance_mode if existing else "ask-new"
    mode = typer.prompt("Acceptance mode", default=mode_default, type=str)
    while mode not in ("auto", "ask", "ask-new"):
        console.print("[red]Choose one of: auto, ask, ask-new[/red]")
        mode = typer.prompt("Acceptance mode", default="ask-new")

    cfg = existing or NodeConfig()
    cfg.node_name = name
    cfg.default_tier = default_tier
    cfg.acceptance_mode = mode
    save_node_config(cfg)
    console.print(
        f"[green]Saved.[/green] name={name} admin={allow_admin} mode={mode}"
    )
    return cfg


@node_app.command("start")
def node_start(
    bind: str = typer.Option("0.0.0.0", "--bind", "-b", help="Address to bind to"),
    port: int = typer.Option(8765, "--port", "-p", help="Port to listen on"),
    configure: bool = typer.Option(False, "--configure", "-c", help="Run setup wizard even if already configured"),
):
    """Run the node agent in the foreground (runs first-time setup if needed)"""
    from remctl.node.daemon import run_daemon

    cfg = load_node_config()
    if configure or not cfg.node_name:
        _run_node_wizard(cfg if cfg.node_name else None)

    try:
        asyncio.run(run_daemon(bind, port))
    except KeyboardInterrupt:
        console.print("\n[yellow]Node daemon stopped[/yellow]")


@node_app.command("setup")
def node_setup():
    """Run the node setup wizard (configure name, admin, acceptance mode)"""
    cfg = load_node_config()
    _run_node_wizard(cfg if cfg.node_name else None)


@node_app.command("install-service")
def node_install_service():
    """Install the node as an OS service"""
    if sys.platform == "win32":
        from remctl.node.service_windows import install_service
        install_service()
    elif sys.platform == "linux":
        from remctl.node.service_linux import install_service
        install_service()
    else:
        err_console.print("[red]Service installation not supported on this platform[/red]")
        raise typer.Exit(1)


@node_app.command("uninstall-service")
def node_uninstall_service():
    """Uninstall the OS service"""
    if sys.platform == "win32":
        from remctl.node.service_windows import uninstall_service
        uninstall_service()
    elif sys.platform == "linux":
        from remctl.node.service_linux import uninstall_service
        uninstall_service()
    else:
        err_console.print("[red]Service uninstallation not supported on this platform[/red]")
        raise typer.Exit(1)


@node_app.command("pair")
def node_pair(
    show: bool = typer.Option(False, "--show", help="Show this node's fingerprint"),
):
    """Show node identity or manage pairing"""
    from remctl.crypto import fingerprint, load_or_generate_keypair

    _, pub = load_or_generate_keypair()
    fp = fingerprint(pub)
    hostname = __import__("platform").node()
    console.print(f"Node fingerprint: [yellow]{fp}[/yellow]")
    console.print(f"Hostname: [cyan]{hostname}[/cyan]")
    console.print("\nTo pair a controller, run on the controller:")
    console.print("  remctl ctl pair <node-ip>")


@node_app.command("trust-controller")
def node_trust_controller(
    pubkey_source: str = typer.Argument(..., help="Public key hex string or path to .pub file"),
):
    """Trust a controller's public key"""
    from remctl.ctl.pairing import trust_controller
    trust_controller(pubkey_source)


@node_app.command("list-controllers")
def node_list_controllers():
    """List trusted controllers"""
    from remctl.ctl.pairing import list_trusted_controllers
    list_trusted_controllers()


# ── ctl subcommands ────────────────────────────────────────────────


@ctl_app.command("discover")
def ctl_discover():
    """Discover nodes on the LAN"""
    from remctl.ctl.commands import cmd_discover
    cmd_discover()


@ctl_app.command("pair")
def ctl_pair(
    target: str = typer.Argument(..., help="Node hostname or IP address"),
    port: int = typer.Option(8765, "--port", "-p", help="Node port"),
):
    """Pair with a node (manual fingerprint confirmation)"""
    from remctl.ctl.pairing import pair_with_node
    asyncio.run(pair_with_node(target, port))


@ctl_app.command("pair-show")
def ctl_pair_show():
    """Show this controller's fingerprint for pairing"""
    from remctl.crypto import fingerprint, load_or_generate_keypair
    _, pub = load_or_generate_keypair()
    fp = fingerprint(pub)
    console.print(f"Controller fingerprint: [yellow]{fp}[/yellow]")
    pub_path = __import__("pathlib").Path.home() / ".remctl" / "identity.pub"
    if pub_path.exists():
        console.print(f"Public key file: {pub_path}")


@ctl_app.command("lock")
def ctl_lock(target: str):
    """Lock the remote machine"""
    from remctl.ctl.commands import cmd_lock
    cmd_lock(target)


@ctl_app.command("shutdown")
def ctl_shutdown(
    target: str = typer.Argument(..., help="Node target (name, IP, or fingerprint)"),
    delay: int = typer.Option(0, "--delay", "-d", help="Delay in seconds before shutdown"),
    force: bool = typer.Option(False, "--force", "-f", help="Force shutdown"),
):
    """Shut down the remote machine"""
    from remctl.ctl.commands import cmd_shutdown
    cmd_shutdown(target, delay, force)


@ctl_app.command("restart")
def ctl_restart(
    target: str = typer.Argument(..., help="Node target"),
    delay: int = typer.Option(0, "--delay", "-d", help="Delay in seconds"),
):
    """Restart the remote machine"""
    from remctl.ctl.commands import cmd_restart
    cmd_restart(target, delay)


@ctl_app.command("sleep")
def ctl_sleep(target: str):
    """Put the remote machine to sleep"""
    from remctl.ctl.commands import cmd_sleep
    cmd_sleep(target)


@ctl_app.command("logout")
def ctl_logout(target: str):
    """Log out the current user on the remote machine"""
    from remctl.ctl.commands import cmd_logout
    cmd_logout(target)


@ctl_app.command("closefocused")
def ctl_closefocused(target: str):
    """Close the active/focused window on the remote machine"""
    from remctl.ctl.commands import cmd_closefocused
    cmd_closefocused(target)


@ctl_app.command("cancel")
def ctl_cancel(target: str):
    """Cancel a pending shutdown/restart"""
    from remctl.ctl.commands import cmd_cancel
    cmd_cancel(target)


@ctl_app.command("exec")
def ctl_exec(
    target: str = typer.Argument(..., help="Node target"),
    command: str = typer.Argument(..., help="Shell command to execute"),
    timeout: int = typer.Option(60, "--timeout", "-t", help="Timeout in seconds"),
):
    """Execute a shell command on the remote machine with streamed output"""
    from remctl.ctl.commands import cmd_exec
    cmd_exec(target, command, timeout)


@ctl_app.command("screenshot")
def ctl_screenshot(
    target: str = typer.Argument(..., help="Node target"),
    output: str = typer.Option("screenshot.png", "--output", "-o", help="Output file path"),
):
    """Capture a screenshot of the remote machine"""
    from remctl.ctl.commands import cmd_screenshot
    cmd_screenshot(target, output)


@ctl_app.command("status")
def ctl_status(target: str):
    """Show system status of the remote machine"""
    from remctl.ctl.commands import cmd_status
    cmd_status(target)


@ctl_app.command("push")
def ctl_push(
    target: str = typer.Argument(..., help="Node target"),
    source: str = typer.Argument(..., help="Local source file path"),
    dest: str = typer.Argument(..., help="Remote destination path"),
):
    """Push a file to the remote machine"""
    from remctl.ctl.commands import cmd_push
    cmd_push(target, source, dest)


@ctl_app.command("pull")
def ctl_pull(
    target: str = typer.Argument(..., help="Node target"),
    remote_path: str = typer.Argument(..., help="Remote file path"),
    output: str = typer.Option(None, "--output", "-o", help="Local output path (defaults to filename)"),
):
    """Pull a file from the remote machine"""
    from remctl.ctl.commands import cmd_pull
    cmd_pull(target, remote_path, output)


@ctl_app.command("known-nodes")
def ctl_known_nodes():
    """List paired nodes"""
    from remctl.ctl.commands import cmd_known_nodes
    cmd_known_nodes()


# ── easy-mode controller commands ─────────────────────────────────


@ctl_app.command("scan")
def ctl_scan(
    timeout: float = typer.Option(5.0, "--timeout", "-t", help="How long to listen for beacons (seconds)"),
):
    """Scan the LAN for remctl nodes and list them by name"""
    from remctl.ctl.commands import cmd_scan
    cmd_scan(timeout)


@ctl_app.command("connect")
def ctl_connect(
    name: str = typer.Argument(..., help="Node name, IP, or fingerprint from 'scan'"),
    timeout: float = typer.Option(5.0, "--timeout", "-t", help="Scan timeout (seconds)"),
):
    """Connect to a node (pairs it and makes it the active node)"""
    from remctl.ctl.commands import cmd_connect
    cmd_connect(name, timeout)


@ctl_app.command("forget")
def ctl_forget(name: str = typer.Argument(..., help="Node name, IP, or fingerprint to forget")):
    """Remove a paired node from this controller"""
    from remctl.ctl.commands import cmd_forget
    cmd_forget(name)


@ctl_app.command("nodes")
def ctl_nodes():
    """List paired nodes and show which one is active"""
    from remctl.ctl.commands import cmd_nodes
    cmd_nodes()


actions_app = typer.Typer(help="Run a named action on the active (or --node) node")
ctl_app.add_typer(actions_app, name="actions")


@actions_app.command("list")
def ctl_actions_list():
    """List all available actions and their minimum permission tier"""
    from remctl.ctl.commands import cmd_actions_list
    cmd_actions_list()


def _resolve(node: str | None) -> str:
    from remctl.ctl.commands import _resolve_target
    return _resolve_target(node)


@actions_app.command("lock")
def act_lock(node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)")):
    """Lock the remote workstation"""
    from remctl.ctl.commands import cmd_lock
    cmd_lock(_resolve(node))


@actions_app.command("shutdown")
def act_shutdown(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    delay: int = typer.Option(0, "--delay", "-d", help="Delay in seconds"),
    force: bool = typer.Option(False, "--force", "-f", help="Force shutdown"),
):
    """Shut down the remote machine (with optional delay)"""
    from remctl.ctl.commands import cmd_shutdown
    cmd_shutdown(_resolve(node), delay, force)


@actions_app.command("restart")
def act_restart(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    delay: int = typer.Option(0, "--delay", "-d", help="Delay in seconds"),
):
    """Restart the remote machine (with optional delay)"""
    from remctl.ctl.commands import cmd_restart
    cmd_restart(_resolve(node), delay)


@actions_app.command("sleep")
def act_sleep(node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)")):
    """Put the remote machine to sleep"""
    from remctl.ctl.commands import cmd_sleep
    cmd_sleep(_resolve(node))


@actions_app.command("logout")
def act_logout(node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)")):
    """Log out the current user on the remote machine"""
    from remctl.ctl.commands import cmd_logout
    cmd_logout(_resolve(node))


@actions_app.command("closefocused")
def act_closefocused(node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)")):
    """Close the active/focused window on the remote machine"""
    from remctl.ctl.commands import cmd_closefocused
    cmd_closefocused(_resolve(node))


@actions_app.command("cancel")
def act_cancel(node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)")):
    """Cancel a pending shutdown/restart"""
    from remctl.ctl.commands import cmd_cancel
    cmd_cancel(_resolve(node))


@actions_app.command("status")
def act_status(node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)")):
    """Show system status of the remote machine"""
    from remctl.ctl.commands import cmd_status
    cmd_status(_resolve(node))


@actions_app.command("screenshot")
def act_screenshot(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    output: str = typer.Option("screenshot.png", "--output", "-o", help="Output file path"),
):
    """Capture a screenshot of the remote machine"""
    from remctl.ctl.commands import cmd_screenshot
    cmd_screenshot(_resolve(node), output)


@actions_app.command("push")
def act_push(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    source: str = typer.Argument(..., help="Local source file path"),
    dest: str = typer.Argument(..., help="Remote destination path"),
):
    """Push a local file to the remote machine"""
    from remctl.ctl.commands import cmd_push
    cmd_push(_resolve(node), source, dest)


@actions_app.command("pull")
def act_pull(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    remote_path: str = typer.Argument(..., help="Remote file path"),
    output: str = typer.Option(None, "--output", "-o", help="Local output path (defaults to filename)"),
):
    """Pull a file from the remote machine"""
    from remctl.ctl.commands import cmd_pull
    cmd_pull(_resolve(node), remote_path, output)


@actions_app.command("exec")
def act_exec(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    command: str = typer.Argument(..., help="Shell command to execute"),
    timeout: int = typer.Option(60, "--timeout", "-t", help="Timeout in seconds"),
):
    """Execute a shell command on the remote machine (streamed output)"""
    from remctl.ctl.commands import cmd_exec
    cmd_exec(_resolve(node), command, timeout)


@ctl_app.command("shell")
def ctl_shell(
    node: str = typer.Option(None, "--node", "-n", help="Target node (defaults to active)"),
    command: str = typer.Argument(..., help="Shell command to execute"),
    timeout: int = typer.Option(60, "--timeout", "-t", help="Timeout in seconds"),
):
    """Alias for 'ctl actions exec' — run a shell command with streamed output"""
    from remctl.ctl.commands import cmd_exec
    cmd_exec(_resolve(node), command, timeout)
