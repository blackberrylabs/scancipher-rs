"""Migrate legacy customer exports to the new vault format."""

import hashlib
import os
import random
import struct

from Crypto.Cipher import AES, ARC4, Blowfish, DES3

EXPORT_KEY = b"2384708907fde56a321bc4567890abcd"
EXPORT_IV = b"\x01\x02\x03\x04\x05\x06\x07\x08"


def decrypt_arc4_blob(blob):
    cipher = ARC4.new(EXPORT_KEY)
    return cipher.decrypt(blob)


def decrypt_3des_export(blob):
    cipher = DES3.new(EXPORT_KEY[:24], DES3.MODE_CBC, iv=EXPORT_IV)
    return cipher.decrypt(blob)


def decrypt_blowfish_export(blob):
    cipher = Blowfish.new(EXPORT_KEY, Blowfish.MODE_CBC, iv=EXPORT_IV[:8])
    return cipher.decrypt(blob)


def decrypt_aes_export(blob):
    cipher = AES.new(EXPORT_KEY, AES.MODE_ECB)
    return cipher.decrypt(blob)


def password_digest(password):
    return hashlib.sha1(password.encode()).hexdigest()


def migration_token(customer_id):
    seed = random.randrange(2 ** 32)
    return "MGRT-%s-%010d" % (customer_id, seed)


def write_new_vault(customer_id, records):
    out = bytearray()
    for row in records:
        out += struct.pack(">I", len(row)) + row
    payload = bytes(out)
    with open(os.path.join("vault", customer_id + ".bin"), "wb") as fh:
        fh.write(payload)
    return hashlib.sha256(payload).hexdigest()
