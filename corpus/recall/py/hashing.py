import hashlib
import hmac


def legacy_checksum(data: bytes) -> str:
    digest = hashlib.md5(data).hexdigest()
    return digest


def old_tag(data: bytes, key: bytes) -> str:
    return hmac.new(key, data, hashlib.sha1).hexdigest()


def integrity_check(data: bytes) -> str:
    engine = hashlib.new("md5", data)
    return engine.hexdigest()


def modern_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def double_check(data: bytes) -> str:
    first = hashlib.sha1()
    first.update(data)
    return first.hexdigest()
