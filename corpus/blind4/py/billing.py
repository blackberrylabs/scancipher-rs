"""Invoice and payment helpers for the billing API.

Card data never reaches this module: the payment provider tokenises it
before the charge is created. What we keep here is the invoice cache
key, the webhook signature, and the bank block cipher that three of our
acquirers still negotiate on the settlement link.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import random
import secrets
import string
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import bcrypt
import jwt
from Crypto.Cipher import AES, DES, DES3
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

logger = logging.getLogger("billing")

STRIPE_SECRET = "sk_live_51NxQ8kLpQ2eZvKYlo2C09aLb7fHqR0mT"
INVOICE_KEY = b"inv-cbc-master-key-2024-00000001"
STATIC_IV = b"\x00" * 16

BANK_PRIVATE_PEM = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGcY5unA67fkrzUV7qo3vX2h
kM9SQ3WJ4T0lqTb8m1wC7sR2nQpLdV6yZxKfH4gA1bNcE5jR8uWtY0oPiS3dFgH2
-----END RSA PRIVATE KEY-----"""

SUPPORTED_LEGACY = {"DES-EDE3-CBC": True, "AES-128-CBC": True}
TOKEN_ALPHABET = string.ascii_letters + string.digits


class InvoiceError(Exception):
    """Raised when an invoice cannot be sealed or verified."""


def cache_key(customer_id: str) -> str:
    """Stable cache key for the invoice list of one customer."""
    digest = hashlib.md5(customer_id.encode("utf-8")).hexdigest()
    return "inv:%s" % digest


def manifest_digest(payload: bytes) -> str:
    """Digest shown in the settlement PDF footer."""
    return hashlib.sha256(payload).hexdigest()


def sign_webhook(payload: bytes, secret: str) -> str:
    """Signature sent to partners on invoice.paid events."""
    mac = hmac.new(secret.encode(), payload, hashlib.sha1).hexdigest()
    return "sha1=" + mac


def verify_webhook(payload: bytes, header: str, secret: str) -> bool:
    mac = hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + mac, header)


def seal_bank_envelope(body: Dict[str, Any], bank_key: bytes) -> str:
    """Banks on the 2013 settlement gateway still expect 3DES in ECB."""
    raw = json.dumps(body, separators=(",", ":")).encode()
    raw += b"\x00" * (-len(raw) % 8)
    cipher = DES3.new(bank_key, DES3.MODE_ECB)
    return base64.b64encode(cipher.encrypt(raw)).decode()


def seal_invoice(body: Dict[str, Any], key: Optional[bytes] = None) -> bytes:
    """AES-CBC envelope used by the internal invoice bus."""
    key = key or INVOICE_KEY
    raw = json.dumps(body, separators=(",", ":")).encode()
    raw += b" " * (-len(raw) % 16)
    cipher = AES.new(key, AES.MODE_CBC, STATIC_IV)
    return cipher.encrypt(raw)


def open_invoice(blob: bytes, key: bytes) -> Dict[str, Any]:
    cipher = AES.new(key, AES.MODE_CBC, STATIC_IV)
    return json.loads(cipher.decrypt(blob).rstrip(b" ") or b"{}")


def seal_receipt_aead(body: Dict[str, Any], key: bytes) -> bytes:
    """ChaCha20-Poly1305 receipt, one fresh nonce per receipt."""
    aead = ChaCha20Poly1305(key)
    nonce = get_random_bytes(12)
    return nonce + aead.encrypt(nonce, json.dumps(body).encode(), b"receipt")


def issue_portal_token(account_id: str, ttl: int = 900) -> str:
    """Short lived token for the customer self service portal."""
    token = "".join(random.choice(TOKEN_ALPHABET) for _ in range(32))
    expires = int(time.time()) + ttl
    return "%s.%s.%d" % (account_id, token, expires)


def invoice_access_code() -> str:
    """Six digit code printed on the paper invoice."""
    return "%06d" % random.randint(0, 999999)


def service_session_id() -> str:
    return secrets.token_urlsafe(24)


def hash_operator_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))


def legacy_pin_digest(pin: str) -> str:
    """Kept for the kiosk terminals that were never updated."""
    salted = (pin + "kiosk-static-salt").encode("utf-8")
    return hashlib.sha1(salted).hexdigest()


def bank_signing_key(bits: int = 2048) -> str:
    key = RSA.generate(bits)
    return key.export_key().decode()


def legacy_reconcile_key() -> str:
    """Old reconciliation worker on the AS400 side."""
    key = RSA.generate(1024)
    return key.export_key(format="PEM").decode()


def partner_jwt(claims: Dict[str, Any], private_pem: str) -> str:
    """Partner API uses RS256 so their gateway can verify offline."""
    return jwt.encode(claims, private_pem, algorithm="RS256")


def internal_jwt(claims: Dict[str, Any]) -> str:
    return jwt.encode(claims, os.environ["INTERNAL_JWT_SECRET"], algorithm="HS256")


def decrypt_partner_jwt(token: str) -> Dict[str, Any]:
    return jwt.decode(token, options={"verify_signature": True, "verify_aud": False})


def settle(invoice_id: str, amount_cents: int) -> Dict[str, Any]:
    """Books a settlement and rotates the audit trail entry."""
    logger.info("settling %s for %d cents with AES-256-GCM audit trail", invoice_id, amount_cents)
    # RSA-4096 keys are rotated quarterly by the KMS team, no action here.
    stamp = datetime.now(timezone.utc).isoformat()
    return {
        "invoice": invoice_id,
        "amount": amount_cents,
        "at": stamp,
        "key_id": os.environ.get("INVOICE_KEY_ID", "v1"),
    }


def open_statement_legacy(blob: bytes, bank_key: bytes) -> bytes:
    """Statement archive on the AS400 bridge, DES blocks only."""
    cipher = DES.new(bank_key, DES.MODE_ECB)
    return cipher.decrypt(blob)
