from __future__ import annotations

import asyncio
import json
import logging
import socket
import time
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class PeerEntry:
    hostname: str
    os: str
    fingerprint: str
    address: str
    port: int
    name: str = ""
    last_seen: float = field(default_factory=time.time)

    def is_stale(self, ttl: float = 30.0) -> bool:
        return time.time() - self.last_seen > ttl

    @property
    def display_name(self) -> str:
        return self.name or self.hostname


DISCOVERY_PORT = 8766
DISCOVERY_MAGIC = b"REMCTL_DISCOVER_V1"


def _get_local_ips() -> list[str]:
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addr = str(info[4][0])
            if addr and not addr.startswith("127.") and ":" not in addr:
                ips.append(addr)
        if not ips:
            ips.append("127.0.0.1")
    except Exception:
        ips = ["127.0.0.1"]
    return ips


def make_beacon(hostname: str, os_str: str, fingerprint: str, port: int, name: str = "") -> bytes:
    payload = json.dumps({
        "hostname": hostname,
        "os": os_str,
        "fingerprint": fingerprint,
        "port": port,
        "name": name,
    }).encode("utf-8")
    return DISCOVERY_MAGIC + payload


def parse_beacon(data: bytes, sender_addr: str) -> PeerEntry | None:
    if not data.startswith(DISCOVERY_MAGIC):
        return None
    try:
        payload = json.loads(data[len(DISCOVERY_MAGIC):].decode("utf-8"))
        return PeerEntry(
            hostname=payload["hostname"],
            os=payload["os"],
            fingerprint=payload["fingerprint"],
            address=sender_addr,
            port=payload["port"],
            name=payload.get("name", ""),
        )
    except (json.JSONDecodeError, KeyError, UnicodeDecodeError):
        return None


class DiscoveryProtocol(asyncio.DatagramProtocol):
    def __init__(self, peer_table: dict[str, PeerEntry]) -> None:
        super().__init__()
        self.peer_table = peer_table
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.DatagramTransport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        sender_ip = addr[0]
        entry = parse_beacon(data, sender_ip)
        if entry:
            key = f"{entry.fingerprint}@{entry.address}"
            self.peer_table[key] = entry

    def error_received(self, exc: Exception) -> None:
        logger.warning("discovery protocol error: %s", exc)


class DiscoveryBroadcaster:
    def __init__(
        self,
        hostname: str,
        os_str: str,
        fingerprint: str,
        port: int,
        interval: float = 5.0,
        name: str = "",
    ) -> None:
        self.hostname = hostname
        self.os_str = os_str
        self.fingerprint = fingerprint
        self.port = port
        self.name = name
        self.interval = interval
        self._running = False

    async def start(self) -> None:
        self._running = True
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setblocking(False)
        beacon = make_beacon(self.hostname, self.os_str, self.fingerprint, self.port, self.name)
        while self._running:
            try:
                sock.sendto(beacon, ("<broadcast>", DISCOVERY_PORT))
            except Exception as exc:
                logger.debug("broadcast error: %s", exc)
            await asyncio.sleep(self.interval)
        sock.close()

    def stop(self) -> None:
        self._running = False
