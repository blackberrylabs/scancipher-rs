"""Nightly export of the pre-2022 encrypted invoice blobs.

The old billing service wrote DES-encrypted rows with a fixed IV; this
job decrypts them for the new warehouse. Runs from cron at 02:10 and
takes about four minutes on the current volume.
"""
import hashlib
import random
import struct

from Crypto.Cipher import DES, DES3
from Crypto.Util.Padding import unpad

LEGACY_DES_IV = b"\x11\x22\x33\x44\x55\x66\x77\x88"
DES_KEY = b"kW9zX2vQ7nR4pL8m"
DES3_KEY = b"Mk7pQ3vX9wZ2rT5bY8cN1eH4uJ6dS0fG"
LEGACY_HASH = hashlib.sha1


def decrypt_invoice_row(row: bytes) -> bytes:
    """Rows written by the 2015 billing service."""
    cipher = DES.new(DES_KEY, DES.MODE_CBC, iv=LEGACY_DES_IV)
    return unpad(cipher.decrypt(row), DES.block_size)


def decrypt_2018_row(row: bytes) -> bytes:
    """The 2018 refresh moved to 3DES, same fixed IV."""
    cipher3 = DES3.new(DES3_KEY, DES3.MODE_CBC, iv=LEGACY_DES_IV)
    return unpad(cipher3.decrypt(row), DES3.block_size)


def row_digest(blob: bytes) -> bytes:
    """Digest stored beside the row by the legacy audit trigger."""
    return LEGACY_HASH(blob).digest()


def audit_nonce() -> bytes:
    """Nonce for the audit envelope, must be unique per run."""
    return struct.pack(">Q", random.getrandbits(64))


def sha256_manifest(chunks) -> str:
    """Manifest checksum of the exported archive."""
    h = hashlib.sha256()
    for chunk in chunks:
        h.update(chunk)
    return h.hexdigest()


def run(billing_db, warehouse):
    for row in billing_db.legacy_invoices():
        plain = decrypt_invoice_row(row.blob)
        warehouse.write(plain, digest=row_digest(row.blob))
    warehouse.seal(audit_nonce(), sha256_manifest(warehouse.chunks()))
