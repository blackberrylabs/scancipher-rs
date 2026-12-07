import oqs
from pqcrypto.kem import kyber768
from pqcrypto.signatures import dilithium2


def encapsulate_session(public_key: bytes):
    kem = oqs.KeyEncapsulation("Kyber768")
    ciphertext, shared_secret = kem.encap_secret(public_key)
    return ciphertext, shared_secret


def make_kyber_keypair():
    public_key, secret_key = kyber768.keypair()
    return public_key, secret_key


def sign_firmware(firmware_hash: bytes, secret_key: bytes) -> bytes:
    return dilithium2.sign(firmware_hash, secret_key)
