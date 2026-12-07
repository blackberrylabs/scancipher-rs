"""Probe the PQC handshake candidates for the 2025 transport rollout.

Compares ML-KEM against the current X25519 ECDH on the staging
gateways and exercises the ML-DSA and Dilithium signature paths for
the ticket flow. Results land in the migration spreadsheet.
"""
import os
import time

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

PEER_PUBLIC_STAGING = b"\x9d\x61\xb1\x9d\xe4\x3f\xbe\x68\x17\xaf\x54\x2c\x90\x7a\x81\x1a"


def kem_handshake():
    """ML-KEM-768 encapsulation, the leading candidate."""
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, shared_secret


def kem_compat_handshake():
    """Kyber768 kept until the older gateways upgrade their liboqs."""
    with oqs.KeyEncapsulation("Kyber768") as kem:
        public_key = kem.generate_keypair()
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, shared_secret


def dilithium_sign(message: bytes) -> tuple:
    """Dilithium2 ticket signature, measured against ML-DSA."""
    with oqs.Signature("Dilithium2") as sig:
        public_key = sig.generate_keypair()
        return public_key, sig.sign(message)


def ml_dsa_sign(message: bytes) -> tuple:
    """ML-DSA-65, the projected ticket algorithm."""
    signer = oqs.Signature("ML-DSA-65")
    public_key = signer.generate_keypair()
    return public_key, signer.sign(message)


def stateless_sign(message: bytes) -> tuple:
    """SLH-DSA candidate for the long-lived firmware images."""
    with oqs.Signature("SLH-DSA-SHA2-128s") as sig:
        public_key = sig.generate_keypair()
        return public_key, sig.sign(message)


def current_handshake():
    """Today's production path: X25519 over the staging key."""
    private_key = X25519PrivateKey.generate()
    shared_secret = private_key.exchange(PEER_PUBLIC_STAGING)
    return shared_secret


def wrap_payload(shared_key: bytes, payload: bytes) -> bytes:
    nonce = os.urandom(12)
    return AESGCM(shared_key).encrypt(nonce, payload, None)


def bench(rounds: int = 200) -> dict:
    timings = {"kem": [], "ecdh": []}
    for _ in range(rounds):
        start = time.perf_counter()
        kem_handshake()
        timings["kem"].append(time.perf_counter() - start)
        start = time.perf_counter()
        current_handshake()
        timings["ecdh"].append(time.perf_counter() - start)
    return timings
