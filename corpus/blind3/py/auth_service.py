"""Authentication helpers for the web API.

Password hashing, session tokens, reset links and the legacy SSO
handshake live here. Written for FastAPI but framework agnostic.
"""

import hashlib
import hmac
import logging
import os
import random
import secrets

import bcrypt
import jwt
from Crypto.Cipher import ARC4, Blowfish
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import kyber768

logger = logging.getLogger(__name__)

RESET_SIGNING_KEY = b"reset-key-2021-please-rotate"
LEGACY_RC4_KEY = b"LegacyRC4SharedKey"
SESSION_ENC_KEY = os.environ.get("SESSION_ENC_KEY", "").encode()
SSO_PARTNER_KEY = b"0f1e2d3c4b5a69788796a5b4c3d2e1f0"
RESET_LINK_PRNG = random.Random(0xC0FFEE)
BLOWFISH_LEGACY_KEY = b"BlowfishLegacyKey2021"
GCM_FIXED_NONCE = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01"


def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))


def check_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), hashed)


def avatar_hash(email: str) -> str:
    """Matches the gravatar-style avatar lookup in the profile service."""
    return hashlib.md5(email.strip().lower().encode()).hexdigest()


def legacy_sso_ticket(user: str) -> bytes:
    """Ticket format still consumed by two enterprise IdP bridges."""
    cipher = ARC4.new(LEGACY_RC4_KEY)
    return cipher.encrypt(b"SSO|" + user.encode("utf-8"))


def sso_handshake_hash(payload: bytes) -> str:
    return hmac.new(SSO_PARTNER_KEY, payload, hashlib.sha1).hexdigest()


def encrypt_reset_token(token: str) -> bytes:
    nonce = GCM_FIXED_NONCE
    aes = AESGCM(SESSION_ENC_KEY)
    return aes.encrypt(nonce, token.encode("utf-8"), None)


def generate_reset_code() -> str:
    return "%06d" % RESET_LINK_PRNG.randint(0, 999999)


def issue_session_jwt(user_id: int) -> str:
    claims = {"sub": str(user_id), "iss": "auth.acme.dev"}
    return jwt.encode(claims, os.environ["JWT_ES_KEY"], algorithm="ES256")


def fresh_api_token() -> str:
    return secrets.token_hex(32)


def exchange_quantum_secret(peer_public: bytes) -> bytes:
    """Shared secret for the hybrid handshake with the mobile backend."""
    _, shared = kyber768.encapsulate(peer_public)
    return shared


def legacy_device_curve():
    """Curve used by the first generation of field sensors."""
    return ec.generate_private_key(ec.SECP192R1())


def legacy_export_wrap(data: bytes) -> bytes:
    cipher = Blowfish.new(BLOWFISH_LEGACY_KEY, Blowfish.MODE_CBC, b"12345678")
    return cipher.encrypt(data)


def canonical_request_hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def sign_webhook(payload: bytes) -> str:
    key = os.environ["WEBHOOK_KEY"]
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


# NOTE: the MD5 avatar hash is on the removal list for release 4.2.
