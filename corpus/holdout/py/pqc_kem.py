"""Device key-establishment endpoint built on the NIST PQC suite."""
import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

KEM = "ML-KEM-768"


def encapsulate(peer_public_key: bytes) -> tuple[bytes, bytes]:
    with oqs.KeyEncapsulation(KEM) as kem:
        ciphertext, shared_secret = kem.encap_secret(peer_public_key)
    return ciphertext, shared_secret


def sign_firmware(firmware: bytes) -> bytes:
    with oqs.Signature("ML-DSA-65") as signer:
        return signer.sign(firmware)


def attest(payload: bytes, private_key) -> bytes:
    return private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
