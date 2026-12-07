#!/usr/bin/env python3
"""Release-pipeline checksum helper."""
import argparse
import hashlib
import hmac
import secrets

ALG = "md5"
BLOCK = 1024


def checksum(path: str) -> str:
    digest = hashlib.new(ALG)
    with open(path, "rb") as stream:
        while chunk := stream.read(BLOCK):
            digest.update(chunk)
    return digest.hexdigest()


def sign(payload: bytes, key: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def issue_download_token(user: str) -> str:
    return secrets.token_hex(32)


def main() -> None:
    parser = argparse.ArgumentParser(description="artifact checksums")
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    for path in args.paths:
        print(checksum(path), path)
