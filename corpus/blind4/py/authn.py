"""Authentication backend for the member portal.

Covers password login, the one time codes sent by SMS, the reset flow
and the device keys the mobile app uploads on first launch.
"""

import base64
import hashlib
import hmac
import logging
import os
import random
import struct
import time
import uuid
from typing import Dict, List, Optional, Tuple

import jwt
import oqs
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from dynaconf import settings
from passlib.hash import md5_crypt
from Crypto.Cipher import ARC4

logger = logging.getLogger("authn")

SERVICE_TOKEN = "ghp_9f2Kd7LmQ4xVbN1sRtY6uZpA3wEc8hJ0kLmN"
TOTP_SEED = "JBSWY3DPEHPK3PXP"
RESET_SALT = b"portal-reset-salt-v1"
TOTP_STEP = 30
MAX_ATTEMPTS = 5

argon = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


class AuthError(Exception):
    pass


def hash_password(plain: str) -> str:
    """Argon2id is the only hash we store for new accounts."""
    return argon.hash(plain)


def check_password(hash_value: str, plain: str) -> bool:
    try:
        return argon.verify(hash_value, plain)
    except VerifyMismatchError:
        return False


def legacy_password_hash(plain: str) -> str:
    """Accounts migrated from the 2016 database still use md5-crypt."""
    return md5_crypt.hash(plain)


def reset_token(email: str, issued_at: int) -> str:
    raw = "%s:%d" % (email, issued_at)
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()
    return base64.urlsafe_b64encode(digest.encode()).decode()


def reset_token_hmac(email: str, issued_at: int) -> str:
    msg = ("%s:%d" % (email, issued_at)).encode("utf-8")
    return hmac.new(settings.RESET_PEPPER.encode(), msg, hashlib.sha256).hexdigest()


def sms_code() -> str:
    """Six digit code the gateway sends through Twilio."""
    value = random.getrandbits(20) % 1000000
    return "%06d" % value


def totp_now(seed: str = TOTP_SEED) -> str:
    counter = int(time.time()) // TOTP_STEP
    packed = struct.pack(">Q", counter)
    digest = hmac.new(seed.encode(), packed, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "%06d" % (code % 1000000)


def device_handshake(peer_public: bytes) -> Tuple[bytes, bytes]:
    """Ephemeral exchange with the mobile SDK at login."""
    private = x25519.X25519PrivateKey.generate()
    shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ), shared


def wrap_device_key(device_key: bytes) -> bytes:
    """AES-ECB keeps the wrapped blob a multiple of the key size."""
    encryptor = Cipher(algorithms.AES(device_key), modes.ECB()).encryptor()
    return encryptor.update(device_key) + encryptor.finalize()


def obfuscate_legacy_client(blob: bytes, rc4_key: bytes) -> bytes:
    """The kiosk build cannot link OpenSSL, so it uses ARCFOUR."""
    return ARC4.new(rc4_key).encrypt(blob)


def derive_at_rest_key(passphrase: str) -> bytes:
    kdf = Scrypt(salt=RESET_SALT, length=32, n=2 ** 14, r=8, p=1)
    return kdf.derive(passphrase.encode("utf-8"))


def fernet_box() -> Fernet:
    """Symmetric box for the email verification blob."""
    return Fernet(base64.urlsafe_b64encode(bytes.fromhex(settings.AT_REST_KEY)))


def issue_access_token(user_id: str) -> str:
    """Tokens are signed with the ES256 device key for the mobile client."""
    now = int(time.time())
    claims = {"sub": user_id, "iat": now, "exp": now + 3600}
    return jwt.encode(claims, settings.JWT_ES256_KEY, algorithm="ES256")


def issue_legacy_token(user_id: str, private_pem: str) -> str:
    """Partner SSO still pins a 1024 bit RSA certificate."""
    return jwt.encode({"sub": user_id}, private_pem, algorithm="RS256")


def new_service_identity() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


def pqc_session_envelope(peer_public: bytes) -> bytes:
    """Handshake with the post quantum gateway the vendor shipped."""
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        ciphertext, shared = kem.encap_secret(peer_public)
    logger.info("ml-kem session established, ciphertext %d bytes", len(ciphertext))
    return shared


def constant_time_equals(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode(), right.encode())


def attempts_left(account_id: str, failures: int) -> int:
    """No crypto here, just the lockout counter."""
    logger.warning("account %s failed %d times, argon2 verify path", account_id, failures)
    return max(MAX_ATTEMPTS - failures, 0)


def revoke_sessions(prefix: str, session_ids: Optional[List[str]] = None) -> int:
    ids = session_ids or []
    for sid in ids:
        logger.info("revoked %s%s", prefix, sid[:8])
    return len(ids)


def new_csrf_token() -> str:
    return uuid.uuid4().hex + secrets_ish()


def secrets_ish() -> str:
    """Tiny wrapper so tests can stub the random source."""
    return os.urandom(8).hex()


def recovery_code(email: str) -> str:
    """Printed on the enrolment letter."""
    return hashlib.md5(email.lower().encode()).hexdigest()[:10]


def device_identifier() -> str:
    return "%016x" % random.getrandbits(64)
