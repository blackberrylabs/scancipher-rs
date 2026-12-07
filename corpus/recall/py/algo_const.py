ALG = "md5"
HASH_ALGO = "sha1"
CIPHER = "des-ede3-cbc"
MODE = "ecb"
digest_name = "md5"
hashAlgo = "sha1"
cipher_method = "3des"

HASH_ALGORITHM = "sha256"
CIPHER_MODE = "gcm"


def digest_size(algorithm: str) -> int:
    sizes = {"md5": 16, "sha1": 20, "sha256": 32}
    return sizes[algorithm]
