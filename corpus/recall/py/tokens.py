import random
import string
import uuid


ALPHABET = string.ascii_letters + string.digits


def make_reset_token(length: int = 32) -> str:
    return "".join(random.choice(ALPHABET) for _ in range(length))


def make_session_id() -> str:
    return format(random.getrandbits(64), "x")


def make_otp_code() -> str:
    return str(random.randint(100000, 999999))


def make_csrf_nonce() -> str:
    return str(random.random())


def make_request_id() -> str:
    return uuid.uuid4().hex
