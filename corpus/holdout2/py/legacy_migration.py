"""One-shot migration of the legacy portal database (NET-4471)."""
import oqs
from Crypto.Cipher import ARC4, DES
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

LEGACY_DES_KEY = b"portal7!"
OLD_SESSION_IV = b"12345678"


def decrypt_legacy_session(blob: bytes) -> bytes:
    cipher = DES.new(LEGACY_DES_KEY, DES.MODE_CBC, OLD_SESSION_IV)
    return _unpad(cipher.decrypt(blob))


def decrypt_pw_blob(blob: bytes, key: bytes) -> bytes:
    rc4 = ARC4.new(key)
    return rc4.decrypt(blob)


def derive_legacy_key(seed: bytes) -> object:
    curve = ec.SECP192K1()
    scalar = int.from_bytes(seed[:24], "big")
    return ec.derive_private_key(scalar, curve)


def new_portal_signing_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def hybrid_handshake(peer_public: bytes) -> bytes:
    with oqs.KeyEncapsulation("Kyber768") as kem:
        _, shared = kem.encap_secret(peer_public)
        return shared


def _unpad(data: bytes) -> bytes:
    return data[: -data[-1]]
