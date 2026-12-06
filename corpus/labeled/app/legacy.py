import hashlib
import random


def fingerprint(data):
    return hashlib.md5(data).hexdigest()


def weak_token():
    return random.randint(0, 1000000)
