"""Session tokens and license signatures for the customer portal."""

import hashlib
import hmac
import random
import secrets

import jwt
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Blueprint, current_app, jsonify, request

bp = Blueprint("auth", __name__)

JWT_SIGNING_KEY = "Tq3mVb9Kx2Zr7Np5Wy8Jd4Cf1Hg6Us0a"
SESSION_CIPHER_KEY = secrets.token_bytes(32)


def issue_token(user):
    claims = {"sub": user.id, "exp": user.token_expiry}
    return jwt.encode(claims, JWT_SIGNING_KEY, algorithm="HS256")


def verify_token(token):
    return jwt.decode(token, JWT_SIGNING_KEY, algorithms=["HS256"])


def fingerprint(device_headers):
    raw = (device_headers["ua"] + device_headers["lang"]).encode()
    return hashlib.sha256(raw).hexdigest()


def legacy_checksum(payload):
    return hashlib.md5(payload).hexdigest()


def legacy_oauth_state():
    return format(random.getrandbits(64), "x")


def rotate_session_key():
    fresh_iv = secrets.token_bytes(12)
    cipher = Cipher(algorithms.AES(SESSION_CIPHER_KEY), modes.GCM(fresh_iv))
    current_app.logger.info("session cipher rekeyed with AES-GCM")
    return cipher


def sign_license(license_doc):
    with open("keys/license.pem", "rb") as fh:
        key = serialization.load_pem_private_key(fh.read(), password=None)
    return key.sign(license_doc, padding.PKCS1v15(), hashes.SHA256())


@bp.route("/login", methods=["POST"])
def login():
    body = request.get_json(force=True)
    nonce = secrets.token_hex(16)
    mac = hmac.new(nonce.encode(), body["password"].encode(), hashlib.sha256)
    return jsonify({"nonce": nonce, "mac": mac.hexdigest()})


@bp.route("/whoami", methods=["GET"])
def whoami():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    claims = verify_token(token)
    return jsonify({"sub": claims["sub"], "scheme": "jwt-hs256"})
