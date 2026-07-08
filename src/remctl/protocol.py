from __future__ import annotations

import base64
import time
from typing import Any, Literal

from pydantic import BaseModel, Field, field_serializer, field_validator

PROTOCOL_VERSION = 1
MAX_CLOCK_SKEW = 30.0


class Handshake(BaseModel):
    version: int = Field(default=PROTOCOL_VERSION)
    identity_pubkey: bytes
    ephemeral_pubkey: bytes
    signature: bytes
    timestamp: float = Field(default_factory=time.time)

    @field_serializer("identity_pubkey", "ephemeral_pubkey", "signature")
    def _serialize_bytes(self, value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    @field_validator("identity_pubkey", "ephemeral_pubkey", "signature", mode="before")
    @classmethod
    def _validate_bytes(cls, value: Any) -> bytes:
        if isinstance(value, str):
            return base64.b64decode(value)
        return value


CommandType = Literal[
    "lock",
    "shutdown",
    "restart",
    "sleep",
    "logout",
    "closefocused",
    "exec",
    "screenshot",
    "status",
    "push",
    "pull",
    "cancel",
]


class Command(BaseModel):
    seq: int
    timestamp: float = Field(default_factory=time.time)
    cmd: CommandType
    args: dict[str, Any] = Field(default_factory=dict)


ResponseChunkType = Literal["stdout", "stderr", "result", "error", "exit"]


class ResponseChunk(BaseModel):
    seq: int
    type: ResponseChunkType
    data: str | bytes | int | dict | None = None

    @field_serializer("data")
    def _serialize_data(self, value: str | bytes | int | dict | None) -> str | int | dict | None:
        if isinstance(value, bytes):
            return "__b64__" + base64.b64encode(value).decode("ascii")
        return value

    @field_validator("data", mode="before")
    @classmethod
    def _validate_data(cls, value: Any) -> str | bytes | int | dict | None:
        if isinstance(value, str) and value.startswith("__b64__"):
            return base64.b64decode(value[len("__b64__"):])
        return value


class PeerInfo(BaseModel):
    hostname: str
    os: str
    fingerprint: str
    address: str | None = None
    port: int = 0


class PushStart(BaseModel):
    filename: str
    total_size: int


class PushChunk(BaseModel):
    offset: int
    data: bytes


class PushEnd(BaseModel):
    checksum: str | None = None


class PullStart(BaseModel):
    filename: str


class PullChunk(BaseModel):
    offset: int
    data: bytes
    is_last: bool = False


class Frame:
    HEADER_SIZE = 4

    @staticmethod
    def encode(data: bytes) -> bytes:
        length = len(data)
        return length.to_bytes(Frame.HEADER_SIZE, "big") + data

    @staticmethod
    def decode_header(data: bytes) -> int:
        if len(data) < Frame.HEADER_SIZE:
            raise ValueError("frame header too short")
        return int.from_bytes(data[:Frame.HEADER_SIZE], "big")
