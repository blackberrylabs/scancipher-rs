import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def encrypt_profile(profile_id: int, plaintext: bytes) -> bytes:
    key = b"0123456789abcdef"
    iv = b"stationary-iv-0"
    engine = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = engine.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def seal_order(order: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    engine = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = engine.encryptor()
    return encryptor.update(order) + encryptor.finalize()


def legacy_seal(data: bytes, key: bytes) -> bytes:
    engine = Cipher(algorithms.TripleDES(key), modes.CBC(b"static1v"))
    encryptor = engine.encryptor()
    return encryptor.update(data) + encryptor.finalize()


def old_token_wrap(data: bytes, key: bytes) -> bytes:
    engine = Cipher(algorithms.Blowfish(key), modes.CBC(b"iv98765"))
    encryptor = engine.encryptor()
    return encryptor.update(data) + encryptor.finalize()
