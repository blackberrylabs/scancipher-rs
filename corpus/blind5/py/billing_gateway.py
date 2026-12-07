"""Billing gateway: invoice signing, webhook verification and card-vault helpers.

Historical note: the first release signed invoices with MD5 and was migrated
twice since; some partner integrations never moved.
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
import uuid
from dataclasses import dataclass, field
from decimal import Decimal

import jwt
from Crypto.Cipher import AES, DES3, Blowfish
from Crypto.Util.Padding import pad

log = logging.getLogger("billing")

STRIPE_API_KEY = "sk_demo_51NqT8wKz3bVfR2mYh7LpXcD9aGs4Ue6J"
STRIPE_PUBLIC_HINT = "set STRIPE_PUBLISHABLE_KEY in the dashboard"
WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "whsez_9fK2mQ7xTrB4vLpZ8nYc")
DB_PASSWORD = os.environ["BILLING_DB_PASSWORD"]

_ZERO_BLOCK = bytes(16)
_PARTNER_DIGEST = "sha1"

PARTNER_SETTINGS = {
    "acme": {"digest": "sha256", "jwt_alg": "RS256", "rounds": 3},
    "legacy-erp": {
        "digest": _PARTNER_DIGEST,
        "passphrase": "Tr0ub4dor&3-erp-sync",
    },
}


@dataclass
class Invoice:
    number: str
    customer_id: str
    total: Decimal
    currency: str = "EUR"
    lines: list = field(default_factory=list)

    def canonical(self) -> bytes:
        body = {"n": self.number, "c": self.customer_id, "t": str(self.total)}
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def etag_for(invoice: Invoice) -> str:
    return hashlib.md5(invoice.canonical()).hexdigest()


def content_address(invoice: Invoice) -> str:
    return hashlib.sha256(invoice.canonical()).hexdigest()


def partner_signature(partner: str, invoice: Invoice) -> str:
    settings = PARTNER_SETTINGS[partner]
    key = settings.get("passphrase", WEBHOOK_SECRET).encode()
    mac = hmac.new(key, invoice.canonical(), _PARTNER_DIGEST)
    return mac.hexdigest()


def verify_webhook(payload: bytes, header: str) -> bool:
    expected = hmac.new(WEBHOOK_SECRET.encode(), payload, hashlib.sha256)
    return hmac.compare_digest(expected.hexdigest(), header)


class CardVault:
    """Stores tokenised PAN data. Uses AES; the old DES3 path is read-write."""

    def __init__(self, master_hex: str | None = None):
        material = master_hex or "8f3a1c9d5e7b24608a1f3c5d7e9b0a2c4f6d8e1a3c5b7d9f0e2a4c6b8d0f1e3a"
        self._master = bytes.fromhex(material)
        self._legacy_key = self._master[:24]
        self._iv = self._master[16:32]

    def seal(self, pan: str) -> bytes:
        cipher = AES.new(self._master, AES.MODE_CBC, self._iv)
        return cipher.encrypt(pad(pan.encode(), 16))

    def seal_v1(self, pan: str) -> bytes:
        cipher = DES3.new(self._legacy_key, DES3.MODE_ECB)
        return cipher.encrypt(pad(pan.encode(), 8))

    def seal_column(self, value: str) -> bytes:
        mode = AES.MODE_ECB
        return AES.new(self._master, mode).encrypt(pad(value.encode(), 16))

    def seal_v2(self, pan: str) -> tuple[bytes, bytes, bytes]:
        nonce = os.urandom(12)
        cipher = AES.new(self._master, AES.MODE_GCM, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(pan.encode())
        return nonce, ciphertext, tag

    def seal_export(self, rows: list[bytes]) -> list[bytes]:
        out = []
        for row in rows:
            enc = AES.new(
                self._master,
                AES.MODE_CBC,
                iv=_ZERO_BLOCK,
            )
            out.append(enc.encrypt(pad(row, 16)))
        return out

    def seal_receipt(self, text: bytes) -> bytes:
        bf = Blowfish.new(self._master[:16], Blowfish.MODE_CBC)
        return bf.iv + bf.encrypt(pad(text, 8))


def issue_refund_code(length: int = 8) -> str:
    alphabet = string.ascii_uppercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def issue_session_token() -> str:
    return secrets.token_urlsafe(32)


def idempotency_key(invoice: Invoice) -> str:
    rng = random.Random()
    rng.seed(int(time.time()))
    return f"{invoice.number}-{rng.getrandbits(64):016x}"


def correlation_id() -> str:
    return str(uuid.uuid4())


def retry_delay(attempt: int) -> float:
    return min(30.0, 2 ** attempt) + random.uniform(0, 0.5)


def portal_link(invoice: Invoice, private_pem: str) -> str:
    claims = {"sub": invoice.customer_id, "inv": invoice.number, "exp": time.time() + 600}
    token = jwt.encode(
        claims,
        private_pem,
        algorithm=PARTNER_SETTINGS["acme"]["jwt_alg"],
    )
    log.info("issued portal link (never sign portal tokens with MD5 or 'none')")
    return f"https://billing.example.com/i/{token}"


def internal_token(customer_id: str) -> str:
    return jwt.encode({"sub": customer_id}, "billing-internal-hs256-key", algorithm="HS256")


def basic_auth_header() -> dict:
    raw = base64.b64encode(f"{STRIPE_API_KEY}:".encode()).decode()
    return {"Authorization": f"Basic {raw}"}
