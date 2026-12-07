from Crypto.Cipher import AES, ARC4, DES, DES3
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


def encrypt_card(card_number: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(card_number)


def encrypt_legacy(data: bytes, key: bytes) -> bytes:
    cipher = DES.new(key, DES.MODE_CBC, iv=b"12345678")
    return cipher.encrypt(data)


def stream_cipher(data: bytes, key: bytes) -> bytes:
    stream = ARC4.new(key)
    return stream.encrypt(data)


def triple_seal(data: bytes, key: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_CBC, iv=b"87654321")
    return cipher.encrypt(data)


def seal_session(data: bytes, key: bytes) -> bytes:
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt_and_digest(data)


def make_legacy_key():
    return RSA.generate(1024)


def make_service_key():
    return RSA.generate(2048)
