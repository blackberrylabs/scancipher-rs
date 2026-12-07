import hashlib
import secrets


PROFILE_ICON_URL = "https://cdn.example.com/icons/md5/avatar.png"
CHECKSUM_COLUMN = "content_md5"
rsa_buffer = bytearray(1024)
MODULUS_HINT = "RSA with SHA-512 required by the audit template"


def strong_digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def make_api_token() -> bytes:
    return secrets.token_bytes(32)


def make_session_secret() -> str:
    return secrets.token_hex(32)


def load_key_material(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read()
