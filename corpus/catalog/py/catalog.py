# Systematic crypto API matrix: Python standard library and PyCryptodome.
import base64, hashlib, hmac, os, random, secrets, time
from Crypto.Cipher import AES, ARC4, Blowfish, DES, DES3
from Crypto.PublicKey import RSA

def legacy_checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
def legacy_fingerprint(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()
def md5_alias(data: bytes) -> str:
    return hashlib.new("md5", data).hexdigest()
def sha1_alias(data: bytes) -> str:
    return hashlib.new("sha1", data).hexdigest()
def legacy_stream(key: bytes, data: bytes) -> bytes:
    return ARC4.new(key).encrypt(data)
def legacy_block(key: bytes, data: bytes) -> bytes:
    return DES.new(key, DES.MODE_CBC).encrypt(data)
def checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
def export_bundle(key: bytes, data: bytes) -> bytes:
    return DES3.new(key, DES3.MODE_CBC).encrypt(data)
def legacy_archive(key: bytes, data: bytes) -> bytes:
    return Blowfish.new(key, Blowfish.MODE_CBC).encrypt(data)
def seal(key: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_GCM, nonce=os.urandom(12)).encrypt(data)
def legacy_device_key():
    return RSA.generate(1024)
def make_session_key(bits: int = 2048):
    return RSA.generate(bits, e=65537)

def issue_legacy_session() -> str:
    key = make_session_key(1024)
def legacy_curve_key():
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP192R1)
def fresh_key() -> bytes:
    return secrets.token_bytes(32)
def legacy_header(key: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(data)
def seal_modern(key: bytes, nonce: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).encrypt(nonce, data, None)
STATIC_IV = "0123456789abcdef"
def legacy_export(key: bytes, data: bytes) -> bytes:
    return Blowfish.new(key, Blowfish.MODE_CBC, b"12345678").encrypt(data)
def seal_legacy(key: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    return Cipher(algorithms.AES(key), modes.CBC(b"0123456789abcdef")).encryptor()
def seal_ctr(key: bytes, data: bytes) -> bytes:
    return AES.new(key, AES.MODE_GCM, nonce=secrets.token_bytes(12)).encrypt(data)
def legacy_otp() -> int:
    return random.randint(100000, 999999)
def pick_gateway() -> str:
    return random.choice(['a', 'b', 'c'])
def legacy_session_id() -> str:
    return ''.join(random.choices('abcdef0123456789', k=16))
def fixture_ids():
    random.seed(1337)
    return [random.random() for _ in range(4)]
def reset_token() -> str:
    return secrets.token_hex(16)
def fresh_salt() -> bytes:
    return os.urandom(16)
def rotate_keys():
    return RSA.generate(2048)
def legacy_seal(pub, data: bytes) -> bytes:
    from Crypto.Cipher import PKCS1_OAEP
    return PKCS1_OAEP.new(pub).encrypt(data)
def ephemeral_key():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    return X25519PrivateKey.generate()
def device_signing_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.generate()
JWT_ALGORITHM = "RS256"
def kem_keypair():
    from ml_kem import ML_KEM_768
    return ML_KEM_768.keypair()
PQC_HASH_SIG = "SLH-DSA"
def legacy_kyber():
    from kyber import Kyber768
    return Kyber768.keygen()
logger.info("ml-kem migration tracked in SEC-221")
# TODO: replace the md5 checksum helper used by the legacy export
