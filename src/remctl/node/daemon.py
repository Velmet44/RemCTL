from __future__ import annotations

import asyncio
import logging
import platform as plat
import sys
import time
from collections import defaultdict

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from remctl.config import (
    KnownPeer,
    load_known_controllers,
    load_node_config,
    save_known_controllers,
)
from remctl.crypto import (
    SecureChannel,
    derive_session_key,
    fingerprint_from_bytes,
    generate_ephemeral_keypair,
    load_or_generate_keypair,
    public_key_bytes,
    verify,
)
from remctl.discovery import DiscoveryBroadcaster
from remctl.node.handlers import CommandHandler
from remctl.protocol import (
    PROTOCOL_VERSION,
    Command,
    Frame,
    Handshake,
    ResponseChunk,
)

logger = logging.getLogger(__name__)


class RateLimiter:
    def __init__(self, max_attempts: int = 5, window: float = 60.0, ban_duration: float = 300.0):
        self.max_attempts = max_attempts
        self.window = window
        self.ban_duration = ban_duration
        self._attempts: dict[str, list] = defaultdict(list)
        self._banned: dict[str, float] = {}

    def is_banned(self, ip: str) -> bool:
        if ip in self._banned:
            if time.time() - self._banned[ip] < self.ban_duration:
                return True
            del self._banned[ip]
        return False

    def record_failure(self, ip: str) -> None:
        now = time.time()
        self._attempts[ip] = [t for t in self._attempts[ip] if now - t < self.window]
        self._attempts[ip].append(now)
        if len(self._attempts[ip]) >= self.max_attempts:
            self._banned[ip] = now
            del self._attempts[ip]

    def record_success(self, ip: str) -> None:
        self._attempts.pop(ip, None)


class NodeDaemon:
    def __init__(self, bind_address: str = "0.0.0.0", port: int = 8765) -> None:
        self.bind_address = bind_address
        self.port = port
        self._private_key, self._public_key = load_or_generate_keypair()
        self._broadcaster: DiscoveryBroadcaster | None = None
        self._rate_limiter = RateLimiter()

    async def start(self) -> None:
        hostname = plat.node()
        os_str = f"{plat.system()} {plat.release()}"
        cfg = load_node_config()
        fp = fingerprint_from_bytes(public_key_bytes(self._public_key))
        node_name = cfg.node_name or hostname
        self._broadcaster = DiscoveryBroadcaster(hostname, os_str, fp, self.port, name=node_name)
        asyncio.create_task(self._broadcaster.start())

        server = await asyncio.start_server(
            self._handle_client,
            host=self.bind_address,
            port=self.port,
        )
        addr = server.sockets[0].getsockname()
        logger.info("node daemon listening on %s:%s", addr[0], addr[1])
        async with server:
            await server.serve_forever()

    def stop(self) -> None:
        if self._broadcaster:
            self._broadcaster.stop()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        peer_ip, peer_port = writer.get_extra_info("peername")
        if self._rate_limiter.is_banned(peer_ip):
            logger.warning("rejected connection from banned IP: %s", peer_ip)
            writer.close()
            return

        try:
            source_fp = await self._perform_handshake(reader, writer)
            if source_fp is None:
                self._rate_limiter.record_failure(peer_ip)
                return
            self._rate_limiter.record_success(peer_ip)
            logger.info("authenticated connection from %s (fp=%s)", peer_ip, source_fp)
            await self._command_loop(reader, writer, source_fp)
        except asyncio.TimeoutError:
            logger.warning("timeout from %s", peer_ip)
        except ConnectionResetError:
            logger.debug("connection reset from %s", peer_ip)
        except Exception as exc:
            logger.error("error handling client %s: %s", peer_ip, exc)
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _perform_handshake(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> str | None:
        try:
            data = await asyncio.wait_for(reader.readexactly(Frame.HEADER_SIZE), timeout=10)
            length = Frame.decode_header(data)
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=10)
        except asyncio.IncompleteReadError:
            return None

        try:
            hs = Handshake.model_validate_json(payload)
        except Exception:
            return None

        if hs.version != PROTOCOL_VERSION:
            logger.warning("protocol version mismatch: got %d, expected %d", hs.version, PROTOCOL_VERSION)
            return None

        try:
            peer_long_term = ed25519.Ed25519PublicKey.from_public_bytes(hs.identity_pubkey)
            peer_ephemeral = x25519.X25519PublicKey.from_public_bytes(hs.ephemeral_pubkey)
        except Exception:
            return None

        if not verify(hs.ephemeral_pubkey, hs.signature, peer_long_term):
            logger.warning("handshake signature verification failed")
            return None

        if abs(time.time() - hs.timestamp) > 30:
            logger.warning("handshake timestamp out of bounds: %f", hs.timestamp)
            return None

        source_fp = fingerprint_from_bytes(hs.identity_pubkey)

        my_ephemeral_private, my_ephemeral_public = generate_ephemeral_keypair()
        session_key = derive_session_key(
            my_ephemeral_private,
            peer_ephemeral,
            self._public_key,
            peer_long_term,
        )

        response_hs = Handshake(
            identity_pubkey=public_key_bytes(self._public_key),
            ephemeral_pubkey=public_key_bytes(my_ephemeral_public),
            signature=self._private_key.sign(public_key_bytes(my_ephemeral_public)),
        )
        response_data = response_hs.model_dump_json().encode("utf-8")
        writer.write(Frame.encode(response_data))
        await writer.drain()

        self._channel = SecureChannel(session_key)
        self._source_fp = source_fp

        controllers = load_known_controllers()
        known = source_fp in controllers
        cfg = load_node_config()
        need_prompt = (not known) or cfg.acceptance_mode == "ask"
        if need_prompt:
            allowed = await self._check_acceptance(source_fp, writer, known=known)
            if not allowed:
                return None

        paired_chunk = ResponseChunk(seq=0, type="result", data="paired")
        writer.write(Frame.encode(self._channel.encrypt(paired_chunk.model_dump_json().encode("utf-8"))))
        await writer.drain()

        return source_fp

    async def _check_acceptance(
        self,
        source_fp: str,
        writer: asyncio.StreamWriter,
        known: bool = False,
    ) -> bool:
        cfg = load_node_config()
        mode = cfg.acceptance_mode

        if mode == "auto":
            if not known:
                self._add_controller(source_fp, cfg.default_tier)
            logger.info("auto-accepted controller: %s (tier=%s)", source_fp, cfg.default_tier)
            return True

        has_tty = sys.stdin.isatty() if sys.stdin else False
        if not has_tty:
            logger.warning("no TTY for approval prompt; denying controller %s (mode=%s)", source_fp, mode)
            reject = ResponseChunk(seq=0, type="error", data="rejected: node requires manual approval")
            try:
                writer.write(Frame.encode(self._channel.encrypt(reject.model_dump_json().encode("utf-8"))))
                await writer.drain()
            except Exception:
                pass
            return False

        prompt = (
            f"\n[remctl] Controller {source_fp} is requesting to connect.\n"
            f"[remctl] Acceptance mode is '{mode}'. Allow this controller? [y/N]: "
        )
        try:
            answer = await asyncio.to_thread(input, prompt)
        except Exception:
            return False
        if answer.strip().lower() != "y":
            logger.warning("controller %s denied by operator", source_fp)
            reject = ResponseChunk(seq=0, type="error", data="rejected by operator")
            try:
                writer.write(Frame.encode(self._channel.encrypt(reject.model_dump_json().encode("utf-8"))))
                await writer.drain()
            except Exception:
                pass
            return False

        if not known:
            self._add_controller(source_fp, cfg.default_tier)
        logger.info("operator-approved controller: %s (tier=%s)", source_fp, cfg.default_tier)
        return True

    def _add_controller(self, source_fp: str, tier: str) -> None:
        controllers = load_known_controllers()
        if source_fp in controllers:
            return
        controllers[source_fp] = KnownPeer(
            fingerprint=source_fp,
            pubkey_hex="",
            hostname="",
            address="",
            port=0,
            tier=tier,
        )
        save_known_controllers(controllers)

    async def _command_loop(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        source_fp: str,
    ) -> None:
        seen_seqs = set()
        while True:
            try:
                header = await asyncio.wait_for(reader.readexactly(Frame.HEADER_SIZE), timeout=300)
                length = Frame.decode_header(header)
                encrypted = await asyncio.wait_for(reader.readexactly(length), timeout=300)
            except asyncio.IncompleteReadError:
                break
            except asyncio.TimeoutError:
                continue

            try:
                plaintext = self._channel.decrypt(encrypted)
                cmd = Command.model_validate_json(plaintext)
            except Exception as exc:
                logger.warning("failed to decrypt/parse command from %s: %s", source_fp, exc)
                continue

            if abs(time.time() - cmd.timestamp) > 30:
                logger.warning("command timestamp out of bounds from %s", source_fp)
                continue

            if cmd.seq in seen_seqs:
                logger.warning("replayed command seq %d from %s", cmd.seq, source_fp)
                continue
            seen_seqs.add(cmd.seq)

            handler = CommandHandler(source_fp)
            last_type = None
            async for chunk in handler.handle(cmd):
                last_type = chunk["type"]
                chunk_bytes = ResponseChunk(**chunk).model_dump_json().encode("utf-8")
                encrypted_chunk = self._channel.encrypt(chunk_bytes)
                try:
                    writer.write(Frame.encode(encrypted_chunk))
                    await writer.drain()
                except Exception:
                    break
            if last_type != "exit":
                exit_chunk = ResponseChunk(seq=cmd.seq, type="exit", data=0)
                try:
                    writer.write(Frame.encode(self._channel.encrypt(
                        exit_chunk.model_dump_json().encode("utf-8"))))
                    await writer.drain()
                except Exception:
                    break


async def run_daemon(bind_address: str = "0.0.0.0", port: int = 8765) -> None:
    daemon = NodeDaemon(bind_address, port)
    await daemon.start()
