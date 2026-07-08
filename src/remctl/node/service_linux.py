from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

SERVICE_NAME = "remctl-node"
SERVICE_FILE = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")

SERVICE_TEMPLATE = """[Unit]
Description=RemCTL Node Agent - Secure LAN remote PC control
After=network.target

[Service]
Type=simple
ExecStart={python} -m remctl node start
Restart=on-failure
RestartSec=5
User={user}
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
"""


def install_service() -> None:
    if SERVICE_FILE.exists():
        print(f"Service {SERVICE_NAME} already exists at {SERVICE_FILE}", file=sys.stderr)
        sys.exit(1)

    python = shutil.which("python3") or shutil.which("python") or sys.executable
    user = subprocess.run(["whoami"], capture_output=True, text=True).stdout.strip()
    content = SERVICE_TEMPLATE.format(python=python, user=user)

    try:
        SERVICE_FILE.write_text(content)
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", SERVICE_NAME], check=True)
        print(f"Systemd unit installed at {SERVICE_FILE}")
        print(f"Run 'systemctl start {SERVICE_NAME}' to start the service")
    except PermissionError:
        print("Permission denied: run with sudo", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"Failed to install service: {e}", file=sys.stderr)
        sys.exit(1)


def uninstall_service() -> None:
    try:
        subprocess.run(["systemctl", "stop", SERVICE_NAME], capture_output=True)
        subprocess.run(["systemctl", "disable", SERVICE_NAME], capture_output=True)
        if SERVICE_FILE.exists():
            SERVICE_FILE.unlink()
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        print(f"Service {SERVICE_NAME} uninstalled successfully")
    except PermissionError:
        print("Permission denied: run with sudo", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"Failed to uninstall service: {e}", file=sys.stderr)
        sys.exit(1)
