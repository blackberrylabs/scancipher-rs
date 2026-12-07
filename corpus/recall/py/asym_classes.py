"""Asymmetric helpers for the records export service.

The 2019 paths use the cryptography library directly; the current
paths run the ML-KEM hybrid.
"""

import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, x25519, x448


def legacy_handshake(peer_public):
    """X25519 over the staging key, kept until the relays upgrade."""
    private_key = x25519.X25519PrivateKey.generate()
    return private_key.exchange(peer_public)


def wide_handshake(peer_public):
    """X448 variant for the long-haul links."""
    private_key = x448.X448PrivateKey.from_private_bytes(os.urandom(56))
    return private_key.exchange(peer_public)


def legacy_signing_key():
    """Ed25519 signing key for the firmware images."""
    return ed25519.Ed25519PrivateKey.generate()


def wide_signing_key(seed):
    """Ed448 signing key for the long-lived images."""
    return ed448.Ed448PrivateKey.from_private_bytes(seed)


def ticket_shared_secret(private_key, peer_public):
    """ECDH over P-256 for the ticket flow."""
    return ec.ECDH(private_key, peer_public)


def legacy_oaep_padding():
    """RSA-OAEP padding parameters, 2019 HSM compatibility."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def legacy_pss_padding():
    """RSA-PSS padding parameters for the audit signatures."""
    return padding.PSS(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        salt_length=padding.PSS.DIGEST_LENGTH,
    )


def seal_record(shared_key, plaintext):
    """AES-GCM seal of one exported record."""
    nonce = os.urandom(12)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(shared_key).encrypt(nonce, plaintext, None)
