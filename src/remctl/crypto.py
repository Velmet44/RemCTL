from __future__ import annotations

import hashlib
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_DIR = Path.home() / ".remctl"
KEY_FILE = KEY_DIR / "identity.key"
PUB_FILE = KEY_DIR / "identity.pub"


def _ensure_key_dir() -> None:
    KEY_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)


def _restrict_key_permissions(path: Path) -> None:
    try:
        import stat
        current = os.stat(path)
        if current.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            os.chmod(path, current.st_mode & ~(stat.S_IRWXG | stat.S_IRWXO))
    except (OSError, AttributeError):
        pass


def generate_keypair() -> tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    private = ed25519.Ed25519PrivateKey.generate()
    public = private.public_key()
    return private, public


def load_or_generate_keypair() -> tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    _ensure_key_dir()
    if KEY_FILE.exists() and PUB_FILE.exists():
        private = load_private_key(KEY_FILE)
        public = load_public_key(PUB_FILE)
        return private, public
    private, public = generate_keypair()
    save_keypair(private, public)
    return private, public


def save_keypair(private: ed25519.Ed25519PrivateKey, public: ed25519.Ed25519PublicKey) -> None:
    _ensure_key_dir()
    private_bytes = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    KEY_FILE.write_bytes(private_bytes)
    _restrict_key_permissions(KEY_FILE)
    public_bytes = public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    PUB_FILE.write_bytes(public_bytes)


def load_private_key(path: Path = KEY_FILE) -> ed25519.Ed25519PrivateKey:
    data = path.read_bytes()
    return ed25519.Ed25519PrivateKey.from_private_bytes(data)


def load_public_key(path: Path = PUB_FILE) -> ed25519.Ed25519PublicKey:
    data = path.read_bytes()
    return ed25519.Ed25519PublicKey.from_public_bytes(data)


def public_key_bytes(pub: ed25519.Ed25519PublicKey | x25519.X25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def fingerprint(pub: ed25519.Ed25519PublicKey) -> str:
    raw = public_key_bytes(pub)
    digest = hashlib.sha256(raw).digest()
    return ":".join(f"{b:02x}" for b in digest)


def fingerprint_from_bytes(pub_bytes: bytes) -> str:
    digest = hashlib.sha256(pub_bytes).digest()
    return ":".join(f"{b:02x}" for b in digest)


def sign(data: bytes, private: ed25519.Ed25519PrivateKey) -> bytes:
    return private.sign(data)


def verify(data: bytes, signature: bytes, public: ed25519.Ed25519PublicKey) -> bool:
    try:
        public.verify(signature, data)
        return True
    except Exception:
        return False


def generate_ephemeral_keypair() -> tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey]:
    private = x25519.X25519PrivateKey.generate()
    public = private.public_key()
    return private, public


def derive_session_key(
    private_ephemeral: x25519.X25519PrivateKey,
    peer_ephemeral: x25519.X25519PublicKey,
    self_long_term_pub: ed25519.Ed25519PublicKey,
    peer_long_term_pub: ed25519.Ed25519PublicKey,
) -> bytes:
    shared_secret = private_ephemeral.exchange(peer_ephemeral)
    self_bytes = public_key_bytes(self_long_term_pub)
    peer_bytes = public_key_bytes(peer_long_term_pub)
    sorted_keys = b"".join(sorted([self_bytes, peer_bytes]))
    info = b"remctl-session-key-v1"
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    )
    key = hkdf.derive(shared_secret + sorted_keys)
    return key


class SecureChannel:
    def __init__(self, session_key: bytes) -> None:
        self._aesgcm = AESGCM(session_key)
        self._seq_send = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, None)
        return nonce + ciphertext

    def decrypt(self, data: bytes) -> bytes:
        if len(data) < 12:
            raise ValueError("data too short to contain nonce")
        nonce = data[:12]
        ciphertext = data[12:]
        return self._aesgcm.decrypt(nonce, ciphertext, None)
