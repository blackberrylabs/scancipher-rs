"""Client SDK for the payments gateway."""

import hashlib
import hmac
import secrets

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import dsa, ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

API_HMAC_SECRET = "vX4nQ9wL2mK7pR5tZ8bC3yH6dJ1fG4sA"
GATEWAY_URL = "https://api.payments.example.com/v1/crypto/settle"


def request_signature(method, path, body):
    raw = method.upper() + path + body
    return hmac.new(API_HMAC_SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()


def legacy_webhook_digest(payload):
    return hashlib.sha1(payload).hexdigest()


def generate_device_token():
    key = dsa.generate_private_key(key_size=1024)
    return key


def device_attest_key():
    return ec.generate_private_key(ec.SECP256R1())


def encrypt_pan(pan, key):
    ctr_nonce = b"4a5e6f70819283a4"
    cipher = Cipher(algorithms.AES(key), modes.CTR(ctr_nonce))
    encryptor = cipher.encryptor()
    return encryptor.update(pan.encode()) + encryptor.finalize()


def fetch_settlement(settlement_id):
    token = secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + token}
    return requests.get(GATEWAY_URL + "/" + settlement_id, headers=headers)


def verify_gateway_jwt(token, public_key):
    return jwt.decode(token, public_key, algorithms=["RS256"])
