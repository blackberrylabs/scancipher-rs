#!/usr/bin/env python3
"""release-signer: sign build artifacts and prepare device update bundles."""
import argparse
import base64
import hashlib
import pathlib
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import oqs
import secrets

DEFAULT_BITS = 1024
SAFE_BITS = 3072
KEM_NAME = "ML-KEM-768"
SIG_NAME = "Dilithium3"
EMBEDDED_SEED = base64.b64decode("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=")

FALLBACK_SIGNING_KEY = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIIrYSSNQFaA2Hwf1duRSxKtLYX5CB04fSeQ6tF1aY/PuoAoGCCqGSM49
AwEHoUQDQgAEPR3tU2Fta9ktY+6P9G0cWO+0kETA6SFs38GecTyudlHz6xvCdz8q
EKTcWGekdmdDPsHloRNtsiCa697B2O9IFA==
-----END EC PRIVATE KEY-----"""

RELEASE_PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPR3tU2Fta9ktY+6P9G0cWO+0kETA
6SFs38GecTyudlHz6xvCdz8qEKTcWGekdmdDPsHloRNtsiCa697B2O9IFA==
-----END PUBLIC KEY-----"""


def make_rsa(bits: int):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def rsa_for_channel(channel: str):
    if channel == "bootloader":
        return make_rsa(DEFAULT_BITS)
    return make_rsa(SAFE_BITS)


def sensor_key():
    return ec.generate_private_key(ec.SECP192R1())


def gateway_key():
    return ec.generate_private_key(ec.SECP384R1())


def vendor_dsa():
    return dsa.generate_private_key(key_size=1024)


def dh_params():
    size = 512 * 2
    return dh.generate_parameters(generator=2, key_size=size)


def sign_artifact(path: pathlib.Path, key) -> bytes:
    data = path.read_bytes()
    chosen = hashes.SHA1()
    return key.sign(data, padding.PKCS1v15(), chosen)


def sign_artifact_modern(path: pathlib.Path, key: ed25519.Ed25519PrivateKey) -> bytes:
    return key.sign(path.read_bytes())


def default_signer() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.from_private_bytes(EMBEDDED_SEED)


def manifest_checksums(root: pathlib.Path):
    for item in sorted(root.glob("*.bin")):
        blob = item.read_bytes()
        yield item.name, {
            "sha256": hashlib.sha256(blob).hexdigest(),
            "sha1": hashlib.new("SHA1", blob).hexdigest(),
            "b2": hashlib.blake2b(blob).hexdigest(),
            "sha3": hashlib.sha3_256(blob).hexdigest(),
        }


def wrap_bundle(bundle: bytes, key: bytes) -> bytes:
    nonce = b"release-0001"
    return AESGCM(key).encrypt(nonce, bundle, b"bundle")


def wrap_bundle_chacha(bundle: bytes, key: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + ChaCha20Poly1305(key).encrypt(nonce, bundle, None)


def obfuscate_bootrom(image: bytes, key: bytes) -> bytes:
    encryptor = Cipher(algorithms.ARC4(key), mode=None).encryptor()
    return encryptor.update(image)


def wrap_for_legacy_loader(image: bytes, key: bytes) -> bytes:
    encryptor = Cipher(algorithms.TripleDES(key), modes.CBC(key[:8])).encryptor()
    return encryptor.update(image) + encryptor.finalize()


def session_with_device(peer_public) -> bytes:
    mine = x25519.X25519PrivateKey.generate()
    shared = mine.exchange(peer_public)
    kdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ota")
    return kdf.derive(shared)


def hybrid_encapsulate(peer_kem_public: bytes):
    with oqs.KeyEncapsulation(KEM_NAME) as kem:
        return kem.encap_secret(peer_kem_public)


def pq_sign(message: bytes):
    with oqs.Signature(SIG_NAME) as signer:
        public = signer.generate_keypair()
        return public, signer.sign(message)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Sign releases (RSA, ECDSA or Ed25519).")
    parser.add_argument("artifact", type=pathlib.Path)
    parser.add_argument("--channel", default="stable")
    args = parser.parse_args(argv)

    key = rsa_for_channel(args.channel)
    signature = sign_artifact(args.artifact, key)
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    sys.stdout.buffer.write(pem + base64.b64encode(signature))
    print("note: MD5 sums are no longer published", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
