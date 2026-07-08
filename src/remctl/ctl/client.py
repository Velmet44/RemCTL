from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncGenerator
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from remctl.crypto import (
    SecureChannel,
    derive_session_key,
    generate_ephemeral_keypair,
    load_or_generate_keypair,
    public_key_bytes,
    sign,
    verify,
)
from remctl.protocol import Command, CommandType, Frame, Handshake, ResponseChunk

logger = logging.getLogger(__name__)


class RemCtlClient:
    def __init__(self, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.host = host
        self.port = port
        self._private_key, self._public_key = load_or_generate_keypair()
        self._channel: SecureChannel | None = None
        self._seq = 0
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None

    async def connect(self) -> None:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(self.host, self.port), timeout=10
        )
        self._reader = r
        self._writer = w

        ephemeral_private, ephemeral_public = generate_ephemeral_keypair()

        hs = Handshake(
            identity_pubkey=public_key_bytes(self._public_key),
            ephemeral_pubkey=public_key_bytes(ephemeral_public),
            signature=sign(public_key_bytes(ephemeral_public), self._private_key),
        )
        request_data = hs.model_dump_json().encode("utf-8")
        w.write(Frame.encode(request_data))
        await w.drain()

        header = await asyncio.wait_for(
            r.readexactly(Frame.HEADER_SIZE), timeout=10
        )
        length = Frame.decode_header(header)
        response_data = await asyncio.wait_for(
            r.readexactly(length), timeout=10
        )

        response_hs = Handshake.model_validate_json(response_data)

        node_identity = ed25519.Ed25519PublicKey.from_public_bytes(
            response_hs.identity_pubkey
        )
        node_ephemeral = x25519.X25519PublicKey.from_public_bytes(
            response_hs.ephemeral_pubkey
        )

        if not verify(
            response_hs.ephemeral_pubkey, response_hs.signature, node_identity
        ):
            raise ValueError("node signature verification failed")

        session_key = derive_session_key(
            ephemeral_private,
            node_ephemeral,
            self._public_key,
            node_identity,
        )

        self._channel = SecureChannel(session_key)

        header = await asyncio.wait_for(r.readexactly(Frame.HEADER_SIZE), timeout=10)
        length = Frame.decode_header(header)
        signal_data = await asyncio.wait_for(r.readexactly(length), timeout=10)
        signal = ResponseChunk.model_validate_json(self._channel.decrypt(signal_data))
        if signal.type == "error" or signal.data == "rejected":
            raise PermissionError(f"connection rejected by node: {str(signal.data)}")

    async def send_command(
        self, cmd: CommandType, args: dict[str, Any] | None = None
    ) -> AsyncGenerator[dict[str, Any], None]:
        ch = self._channel
        w = self._writer
        r = self._reader
        if ch is None or w is None or r is None:
            raise RuntimeError("not connected")

        self._seq += 1
        command = Command(
            seq=self._seq,
            cmd=cmd,
            args=args or {},
        )
        plaintext = command.model_dump_json().encode("utf-8")
        encrypted = ch.encrypt(plaintext)
        w.write(Frame.encode(encrypted))
        await w.drain()

        while True:
            try:
                header = await asyncio.wait_for(
                    r.readexactly(Frame.HEADER_SIZE), timeout=300
                )
            except asyncio.IncompleteReadError:
                break

            length = Frame.decode_header(header)
            encrypted_resp = await asyncio.wait_for(
                r.readexactly(length), timeout=300
            )

            plaintext_resp = ch.decrypt(encrypted_resp)
            chunk = ResponseChunk.model_validate_json(plaintext_resp)

            result: dict[str, Any] = {
                "seq": chunk.seq,
                "type": chunk.type,
                "data": chunk.data,
            }
            yield result

            if chunk.type == "exit" or chunk.type == "error":
                break

    async def close(self) -> None:
        if self._writer:
            try:
                self._writer.close()
            except Exception:
                pass
