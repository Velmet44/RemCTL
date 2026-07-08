from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from remctl.config import (
    KnownPeer,
    load_known_controllers,
    load_known_nodes,
    save_known_controllers,
    save_known_nodes,
)
from remctl.crypto import (
    fingerprint,
    fingerprint_from_bytes,
    generate_ephemeral_keypair,
    load_or_generate_keypair,
    load_public_key,
    public_key_bytes,
    sign,
    verify,
)
from remctl.protocol import Frame, Handshake


def print_fingerprint() -> None:
    _, pub = load_or_generate_keypair()
    fp = fingerprint(pub)
    hostname = __import__("platform").node()
    print(f"Identity fingerprint: {fp}")
    print(f"Hostname: {hostname}")
    print(f"Public key file: {sys.argv[0]}")
    pub_path = Path.home() / ".remctl" / "identity.pub"
    if pub_path.exists():
        print("\nTo trust this controller on a node, run on the node:")
        print(f"  remctl node trust-controller {pub_path}")


async def pair_with_node(host: str, port: int = 8765) -> bool:
    private_key, public_key = load_or_generate_keypair()
    ephemeral_private, ephemeral_public = generate_ephemeral_keypair()

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=10
        )
    except (ConnectionRefusedError, OSError, asyncio.TimeoutError) as e:
        print(f"Failed to connect to {host}:{port}: {e}", file=sys.stderr)
        return False

    try:
        hs = Handshake(
            identity_pubkey=public_key_bytes(public_key),
            ephemeral_pubkey=public_key_bytes(ephemeral_public),
            signature=sign(public_key_bytes(ephemeral_public), private_key),
        )
        request_data = hs.model_dump_json().encode("utf-8")
        writer.write(Frame.encode(request_data))
        await writer.drain()

        header = await asyncio.wait_for(reader.readexactly(Frame.HEADER_SIZE), timeout=10)
        length = Frame.decode_header(header)
        response_data = await asyncio.wait_for(reader.readexactly(length), timeout=10)

        response_hs = Handshake.model_validate_json(response_data)
    except Exception as e:
        print(f"Handshake failed: {e}", file=sys.stderr)
        writer.close()
        return False

    try:
        node_identity = ed25519.Ed25519PublicKey.from_public_bytes(response_hs.identity_pubkey)
        x25519.X25519PublicKey.from_public_bytes(response_hs.ephemeral_pubkey)
    except Exception as e:
        print(f"Invalid node public key: {e}", file=sys.stderr)
        writer.close()
        return False

    if not verify(response_hs.ephemeral_pubkey, response_hs.signature, node_identity):
        print("Node signature verification failed", file=sys.stderr)
        writer.close()
        return False

    node_fp = fingerprint_from_bytes(response_hs.identity_pubkey)
    print(f"Node fingerprint: {node_fp}")
    confirm = input("Do you trust this fingerprint? (yes/no): ").strip().lower()
    if confirm != "yes":
        print("Pairing cancelled by user")
        writer.close()
        return False

    nodes = load_known_nodes()
    nodes[node_fp] = KnownPeer(
        fingerprint=node_fp,
        pubkey_hex=response_hs.identity_pubkey.hex(),
        hostname=host,
        address=host,
        port=port,
        tier="standard",
    )
    save_known_nodes(nodes)
    print(f"Node paired successfully (fingerprint: {node_fp})")
    writer.close()
    return True


def trust_controller(pubkey_source: str) -> None:
    if pubkey_source.endswith(".pub") or pubkey_source.endswith(".key"):
        path = Path(pubkey_source)
        if not path.exists():
            print(f"File not found: {pubkey_source}", file=sys.stderr)
            return
        pub_bytes = path.read_bytes()
        if len(pub_bytes) == 32:
            pass
        else:
            try:
                key = load_public_key(path)
                pub_bytes = public_key_bytes(key)
            except Exception:
                print(f"Could not load public key from {pubkey_source}", file=sys.stderr)
                return
    else:
        try:
            pub_bytes = bytes.fromhex(pubkey_source)
        except ValueError:
            print("Invalid public key format. Provide hex string or path to .pub file", file=sys.stderr)
            return

    if len(pub_bytes) != 32:
        print("Public key must be 32 bytes (64 hex chars)", file=sys.stderr)
        return

    fp = fingerprint_from_bytes(pub_bytes)
    controllers = load_known_controllers()
    if fp in controllers:
        print(f"Controller {fp} already trusted")
        return

    controllers[fp] = KnownPeer(
        fingerprint=fp,
        pubkey_hex=pub_bytes.hex(),
        hostname="",
        address="",
        port=0,
        tier="standard",
    )
    save_known_controllers(controllers)
    print(f"Controller trusted (fingerprint: {fp})")


def list_trusted_controllers() -> None:
    controllers = load_known_controllers()
    if not controllers:
        print("No trusted controllers")
        return
    print(f"Trusted controllers ({len(controllers)}):")
    for fp, peer in controllers.items():
        tier = peer.tier
        print(f"  {fp}  [{tier}]")
