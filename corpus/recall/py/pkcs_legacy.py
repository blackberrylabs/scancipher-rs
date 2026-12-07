"""PyCryptodome legacy padding and aliased imports."""
import hashlib as h

from Crypto.Cipher import AES, DES as D, ARC4 as A, DES3 as TripleD
from Crypto.Hash import SHA256
from Crypto.PublicKey import ECC, RSA
from Crypto.Signature import DSS, PKCS1_OAEP, PKCS1_v1_5, pss
from Crypto.Random import get_random_bytes


def legacy_config_decrypt(payload: bytes, key: bytes) -> bytes:
    cipher = D.new(key, AES.MODE_ECB)
    return cipher.decrypt(payload)


def legacy_stream_decrypt(payload: bytes, key: bytes) -> bytes:
    cipher = A.new(key)
    return cipher.decrypt(payload)


def legacy_export_decrypt(payload: bytes, key: bytes) -> bytes:
    cipher = TripleD.new(key, AES.MODE_CBC, iv=b"12345678")
    return cipher.decrypt(payload)


def wrap_session_key(session_key: bytes, hub_pem: bytes) -> bytes:
    hub_key = RSA.import_key(hub_pem)
    cipher = PKCS1_OAEP.new(hub_key)
    return cipher.encrypt(session_key)


def legacy_envelope(session_key: bytes, hub_pem: bytes) -> bytes:
    hub_key = RSA.import_key(hub_pem)
    cipher = PKCS1_v1_5.new(hub_key)
    return cipher.encrypt(session_key)


def legacy_meter_signature(private_key, message: bytes) -> bytes:
    return pss.new(private_key).sign(message)


def legacy_firmware_signature(private_key, message: bytes) -> bytes:
    signer = DSS.new(private_key, "fips-186-3")
    return signer.sign(message)


def legacy_device_pair():
    return ECC.generate(curve="P-192")


def legacy_tag(payload: bytes) -> bytes:
    return h.md5(payload).digest()


def modern_tag(payload: bytes) -> bytes:
    return h.sha256(payload).digest()


def modern_seal(payload: bytes, key: bytes) -> bytes:
    nonce = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt(payload)


def modern_token() -> bytes:
    import secrets
    return secrets.token_bytes(32)
