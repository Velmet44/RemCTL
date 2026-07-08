from __future__ import annotations

import pytest

from remctl.crypto import (
    SecureChannel,
    derive_session_key,
    fingerprint,
    fingerprint_from_bytes,
    generate_ephemeral_keypair,
    generate_keypair,
    load_private_key,
    load_public_key,
    public_key_bytes,
    save_keypair,
    sign,
    verify,
)


class TestCrypto:
    def test_keypair_generation(self):
        private, public = generate_keypair()
        assert private is not None
        assert public is not None
        pub_bytes = public_key_bytes(public)
        assert len(pub_bytes) == 32

    def test_sign_verify(self):
        private, public = generate_keypair()
        data = b"hello world"
        sig = sign(data, private)
        assert len(sig) == 64
        assert verify(data, sig, public)
        assert not verify(b"tampered", sig, public)

    def test_verify_rejects_tampered_signature(self):
        private, public = generate_keypair()
        data = b"test message"
        sig = sign(data, private)
        tampered = bytearray(sig)
        tampered[0] ^= 0xFF
        assert not verify(data, bytes(tampered), public)

    def test_fingerprint(self):
        _, public = generate_keypair()
        fp = fingerprint(public)
        assert len(fp) > 0
        assert ":" in fp

    def test_fingerprint_from_bytes(self):
        _, public = generate_keypair()
        pub_bytes = public_key_bytes(public)
        fp1 = fingerprint(public)
        fp2 = fingerprint_from_bytes(pub_bytes)
        assert fp1 == fp2

    def test_save_load_keypair(self):
        from remctl.crypto import KEY_FILE, PUB_FILE
        if KEY_FILE.exists():
            KEY_FILE.unlink()
        if PUB_FILE.exists():
            PUB_FILE.unlink()
        private, public = generate_keypair()
        save_keypair(private, public)
        assert KEY_FILE.exists()
        assert PUB_FILE.exists()
        loaded_priv = load_private_key(KEY_FILE)
        loaded_pub = load_public_key(PUB_FILE)
        assert loaded_priv is not None
        assert loaded_pub is not None

    def test_ephemeral_keypair(self):
        priv, pub = generate_ephemeral_keypair()
        assert priv is not None
        assert pub is not None

    def test_session_key_derivation(self):
        alice_priv, alice_pub = generate_keypair()
        bob_priv, bob_pub = generate_keypair()
        alice_eph_priv, alice_eph_pub = generate_ephemeral_keypair()
        bob_eph_priv, bob_eph_pub = generate_ephemeral_keypair()

        alice_key = derive_session_key(alice_eph_priv, bob_eph_pub, alice_pub, bob_pub)
        bob_key = derive_session_key(bob_eph_priv, alice_eph_pub, bob_pub, alice_pub)

        assert alice_key == bob_key
        assert len(alice_key) == 32

    def test_secure_channel_encrypt_decrypt(self):
        private, public = generate_keypair()
        eph_priv, eph_pub = generate_ephemeral_keypair()
        key = derive_session_key(eph_priv, eph_pub, public, public)

        channel = SecureChannel(key)
        plaintext = b"secret message"
        encrypted = channel.encrypt(plaintext)
        assert encrypted != plaintext
        assert len(encrypted) > len(plaintext)

        decrypted = channel.decrypt(encrypted)
        assert decrypted == plaintext

    def test_secure_channel_different_keys_fail(self):
        alice_priv, alice_pub = generate_keypair()
        bob_priv, bob_pub = generate_keypair()
        eve_priv, eve_pub = generate_keypair()

        alice_eph_priv, alice_eph_pub = generate_ephemeral_keypair()
        bob_eph_priv, bob_eph_pub = generate_ephemeral_keypair()

        alice_key = derive_session_key(alice_eph_priv, bob_eph_pub, alice_pub, bob_pub)
        real_bob_key = derive_session_key(bob_eph_priv, alice_eph_pub, bob_pub, alice_pub)
        assert alice_key == real_bob_key

        eve_eph_priv, eve_eph_pub = generate_ephemeral_keypair()
        wrong_key = derive_session_key(eve_eph_priv, alice_eph_pub, eve_pub, alice_pub)

        alice_ch = SecureChannel(alice_key)
        wrong_ch = SecureChannel(wrong_key)

        encrypted = alice_ch.encrypt(b"test")
        with pytest.raises(Exception):
            wrong_ch.decrypt(encrypted)

    def test_secure_channel_tamper_detection(self):
        private, public = generate_keypair()
        eph_priv, eph_pub = generate_ephemeral_keypair()
        key = derive_session_key(eph_priv, eph_pub, public, public)

        channel = SecureChannel(key)
        encrypted = channel.encrypt(b"test data")
        tampered = bytearray(encrypted)
        tampered[15] ^= 0xFF
        with pytest.raises(Exception):
            channel.decrypt(bytes(tampered))
