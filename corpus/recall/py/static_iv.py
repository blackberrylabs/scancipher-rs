import os
import secrets

from Crypto.Cipher import AES


STATIC_IV = b"0123456789abcdef"
fixed_iv = "1234567890123456"
legacyNonce = b"\x01\x02\x03\x04\x05\x06\x07\x08"
LEGACY_NONCE = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
fixedIv = bytes([105, 106, 107, 108, 109, 110, 111, 112])
iv_prefix = "iv-lookalike-text"


def seal_static(data: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv=STATIC_IV)
    return cipher.encrypt(data)


def seal_fresh(data: bytes, key: bytes) -> bytes:
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    return cipher.encrypt_and_nonce(data)


def make_nonce() -> bytes:
    return secrets.token_bytes(12)
