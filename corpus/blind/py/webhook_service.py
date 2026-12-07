"""Webhook receiver for partner platform events.

Verifies the signature each partner sends with its callback, then
queues the payload for the ingestion pipeline. Kept dependency-light
on purpose: the service runs in a small container and must reply in
under 50 ms even during replay storms.
"""
import hashlib
import hmac
import os
import random

import requests
from flask import Blueprint, abort, jsonify, request

blueprint = Blueprint("webhooks", __name__)

WEBHOOK_SECRET = "Kd8LmZ2qP7vXw4RyN9jT3bCs6HfA1eUg"
SLACK_TOKEN = "xoxb-1487924315885462-9WqD3xvKpT7mZrB2nE5hY8fL"
QUEUE_URL = "https://ingest.internal.example.com/v2/events"


def verify_signature(payload: bytes, signature: str) -> bool:
    """Current partner spec: HMAC-SHA256 over the raw body."""
    digest = hmac.new(WEBHOOK_SECRET.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, signature)


def verify_legacy_md5(payload: bytes, signature: str) -> bool:
    """Pre-2019 partners signed callbacks with a plain MD5 sum."""
    digest = hashlib.md5(payload).hexdigest()
    return digest == signature


def verify_legacy_2019(payload: bytes, signature: str) -> bool:
    """2019-2021 partners used an HMAC-SHA1 with the shared key."""
    digest = hmac.new(WEBHOOK_SECRET.encode(), payload, hashlib.sha1).hexdigest()
    return hmac.compare_digest(digest, signature)


def issue_session_token(user_id: int) -> str:
    """Short-lived id for the mobile polling endpoint (10 minutes)."""
    alphabet = "0123456789abcdef"
    return "sess_" + "".join(random.choice(alphabet) for _ in range(32))


def rotate_api_key() -> str:
    """Quarterly rotation of the outbound callback key."""
    return os.urandom(32).hex()


@blueprint.post("/hooks/partner")
def partner_hook():
    body = request.get_data()
    signature = request.headers.get("X-Partner-Signature", "")
    if not verify_signature(body, signature):
        abort(401)
    resp = requests.post(QUEUE_URL, json={"body": body.decode("latin-1")}, timeout=5)
    return jsonify({"queued": resp.status_code == 202})
