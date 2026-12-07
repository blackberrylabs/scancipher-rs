"""Key material helpers for the signing and key exchange services."""

import os

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DEV_KEM_SEED = "5c1f9a3e7b2d8406f1a3c7e9d5b2f08c"


def generate_signing_key(curve="secp256r1"):
    if curve == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if curve == "secp192k1":
        return ec.generate_private_key(ec.SECP192K1())
    return ec.generate_private_key(ec.SECP256R1())


def make_rsa_key(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def vpn_gateway_key():
    return make_rsa_key(1024)


def ephemeral_kex_key():
    peer = x25519.X25519PrivateKey.generate()
    return peer.public_key()


def kdf_shared_key(secret, context):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=context).derive(secret)


def encapsulate_session_key(peer_kem_key):
    kem = oqs.KeyEncapsulation("Kyber768")
    ciphertext, shared = kem.encap_secret(peer_kem_key)
    return ciphertext, shared


def seal_payload(payload, key):
    return AESGCM(key).encrypt(nonce=os.urandom(12), data=payload, associated_data=None)
