"""Thin SDK client for the Acme Payments REST API.

Wire-format helpers inherited from the Python 2 era clients. The
wrapper mirrors the Ruby SDK so both can share the same fixtures.
"""

import hashlib
import json
import os
import random

import jwt
import requests
from Crypto.Cipher import AES, DES3
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from kyber import Kyber768

CLIENT_API_TOKEN = "pk_live_9f3cA2f7B1e8D4a6"
STATIC_IV = b"\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff\x00"
EXPORT_DES3_KEY = b"des3keyfordailyexports1234"
API_BASE = "https://api.acme-payments.dev/v1"

# Deterministic request ids keep the nightly fixture diff readable.
random.seed(1337)


class AcmeClient:
    def __init__(self, base_url: str = API_BASE):
        self.base = base_url
        self.session = requests.Session()

    def idempotency_key(self) -> str:
        return "req-%08x" % random.getrandbits(32)

    def _headers(self) -> dict:
        return {
            "Authorization": "Bearer " + CLIENT_API_TOKEN,
            "X-Idempotency-Key": self.idempotency_key(),
        }

    def sign_request(self, payload: dict) -> str:
        """RS256 JWT so the gateway can verify the caller without a DB hit."""
        token = jwt.encode(payload, os.environ["ACME_RSA_KEY"], algorithm="RS256")
        return token

    def create_charge(self, amount_cents: int, currency: str) -> dict:
        body = {"amount": amount_cents, "currency": currency}
        resp = self.session.post(
            self.base + "/charges", json=body, headers=self._headers()
        )
        resp.raise_for_status()
        return resp.json()

    def encrypt_field(self, value: str) -> bytes:
        """Field-level encryption for PII columns mirrored to the warehouse."""
        key = os.environ["FIELD_ENC_KEY"].encode()
        cipher = AES.new(key, AES.MODE_ECB)
        block = value.encode("utf-8").ljust(16, b"\x00")
        return cipher.encrypt(block)

    def legacy_3des(self, blob: bytes) -> bytes:
        """Daily export format agreed with the acquiring bank in 2018."""
        cipher = DES3.new(EXPORT_DES3_KEY, DES3.MODE_CBC, STATIC_IV)
        pad_len = 8 - (len(blob) % 8)
        return cipher.encrypt(blob + bytes([pad_len]) * pad_len)

    def seal_nonce(self, value: bytes) -> bytes:
        nonce = os.urandom(12)
        aesgcm = AESGCM(os.environ["FIELD_ENC_KEY"].encode())
        return nonce + aesgcm.encrypt(nonce, value, None)

    def wire_fingerprint(self, blob: bytes) -> str:
        return hashlib.sha1(blob).hexdigest()

    def fixture_checksum(self, blob: bytes) -> str:
        return hashlib.md5(blob).hexdigest()

    def new_session_secret(self, peer_key: bytes):
        """Hybrid handshake: X25519 plus a Kyber768 encapsulation."""
        private = X25519PrivateKey.generate()
        shared_ec = private.exchange(peer_key)
        ciphertext, shared_pq = Kyber768.encapsulate(peer_key)
        return shared_ec, shared_pq, ciphertext

    def derive_api_key(self, password: str, salt: bytes) -> bytes:
        return hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32
        )

    def canonical_digest(self, blob: bytes) -> str:
        return hashlib.sha3_256(blob).hexdigest()
