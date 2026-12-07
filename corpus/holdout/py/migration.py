"""One-off decryption helpers from the 2019 vault migration."""
from Crypto.Cipher import ARC4, Blowfish, DES3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

OLD_KEY = b"migration-key-2019"
IV = b"1234567890abcdef"


def decrypt_rc4(blob: bytes) -> bytes:
    return ARC4.new(OLD_KEY).decrypt(blob)


def decrypt_blowfish(blob: bytes) -> bytes:
    return Blowfish.new(OLD_KEY, Blowfish.MODE_CBC, IV).decrypt(blob)


def decrypt_3des(blob: bytes) -> bytes:
    return DES3.new(OLD_KEY, DES3.MODE_ECB).decrypt(blob)


def decrypt_aes(blob: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(OLD_KEY * 2), modes.ECB()).decryptor()
    return decryptor.update(blob)
