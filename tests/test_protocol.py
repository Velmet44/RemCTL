from __future__ import annotations

import time

import pytest
from pydantic import ValidationError

from remctl.protocol import (
    PROTOCOL_VERSION,
    Command,
    Frame,
    Handshake,
    ResponseChunk,
)


class TestProtocol:
    def test_handshake_serialization_roundtrip(self):
        hs = Handshake(
            identity_pubkey=b"\x01" * 32,
            ephemeral_pubkey=b"\x02" * 32,
            signature=b"\x03" * 64,
        )
        data = hs.model_dump_json()
        hs2 = Handshake.model_validate_json(data)
        assert hs2.identity_pubkey == hs.identity_pubkey
        assert hs2.ephemeral_pubkey == hs.ephemeral_pubkey
        assert hs2.signature == hs.signature
        assert hs2.version == PROTOCOL_VERSION

    def test_handshake_default_timestamp(self):
        hs = Handshake(
            identity_pubkey=b"\x01" * 32,
            ephemeral_pubkey=b"\x02" * 32,
            signature=b"\x03" * 64,
        )
        assert abs(hs.timestamp - time.time()) < 2

    def test_command_serialization_roundtrip(self):
        cmd = Command(seq=1, cmd="lock", args={})
        data = cmd.model_dump_json()
        cmd2 = Command.model_validate_json(data)
        assert cmd2.seq == 1
        assert cmd2.cmd == "lock"
        assert cmd2.args == {}

    def test_command_with_args(self):
        cmd = Command(seq=2, cmd="exec", args={"command": "whoami", "timeout": 30})
        data = cmd.model_dump_json()
        cmd2 = Command.model_validate_json(data)
        assert cmd2.args["command"] == "whoami"
        assert cmd2.args["timeout"] == 30

    def test_command_rejects_invalid_cmd(self):
        with pytest.raises(ValidationError):
            Command(seq=1, cmd="invalid_command", args={})

    def test_response_chunk_types(self):
        for ctype in ("stdout", "stderr", "result", "error", "exit"):
            rc = ResponseChunk(seq=1, type=ctype, data="test")  # type: ignore
            assert rc.type == ctype

    def test_response_chunk_invalid_type(self):
        with pytest.raises(ValidationError):
            ResponseChunk(seq=1, type="invalid", data="test")  # type: ignore

    def test_frame_encode_decode(self):
        data = b"hello world"
        framed = Frame.encode(data)
        assert len(framed) == 4 + len(data)
        assert framed[:4] == (11).to_bytes(4, "big")
        assert framed[4:] == data

        length = Frame.decode_header(framed[:4])
        assert length == 11

    def test_frame_header_too_short(self):
        with pytest.raises(ValueError):
            Frame.decode_header(b"\x00\x00")

    def test_command_timestamp_check(self):
        old = time.time() - 60
        cmd = Command(seq=1, cmd="lock", timestamp=old, args={})
        assert abs(time.time() - cmd.timestamp) > 30

    def test_replay_same_seq(self):
        cmd1 = Command(seq=1, cmd="status")
        cmd2 = Command(seq=1, cmd="status")
        assert cmd1.seq == cmd2.seq

    def test_protocol_version_constant(self):
        assert isinstance(PROTOCOL_VERSION, int)
        assert PROTOCOL_VERSION > 0
