#!/usr/bin/env python3
"""Generate corpus/holdout2/labels.toml from anchor strings.

Every expect and clean entry is defined by an anchor substring that must
match exactly one line of its file; the script prints each labeled line
so the anchor can be verified against the intent by eye.
"""
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "corpus" / "holdout2"

# (file, anchor, category, algorithm)
EXPECTS = [
    # --- py ---
    ("py/iot_firmware_updater.py", "LEGACY_DIGEST = MD5.new", "broken-algorithm", "MD5"),
    ("py/iot_firmware_updater.py", "MANIFEST_KEY = ", "hardcoded-secret", "AES-128 key literal"),
    ("py/iot_firmware_updater.py", "MANIFEST_IV = ", "weak-iv", "AES-CBC fixed IV"),
    ("py/iot_firmware_updater.py", "AES.MODE_ECB", "weak-mode", "AES-ECB"),
    ("py/iot_firmware_updater.py", "Blowfish.new", "deprecated-algorithm", "Blowfish"),
    ("py/iot_firmware_updater.py", "random.choice", "insecure-randomness", "random.choice"),
    ("py/iot_firmware_updater.py", "RSA.generate(1024", "short-key", "RSA-1024"),
    ("py/iot_firmware_updater.py", "PKCS1_OAEP.new", "quantum-risk", "RSA-OAEP"),
    ("py/records_export.py", "LEGACY_DIGEST = hashlib.sha1", "broken-algorithm", "SHA-1"),
    ("py/records_export.py", "-----BEGIN EC PRIVATE KEY-----", "hardcoded-secret", "PEM private key"),
    ("py/records_export.py", "modes.ECB()", "weak-mode", "AES-ECB"),
    ("py/records_export.py", "DES3.new", "deprecated-algorithm", "3DES"),
    ("py/records_export.py", "random.getrandbits", "insecure-randomness", "random.getrandbits"),
    ("py/records_export.py", "ec.generate_private_key(ec.SECP256R1())", "quantum-risk", "ECDSA P-256"),
    ("py/records_export.py", "ec.ECDSA(hashes.SHA256())", "quantum-risk", "ECDSA"),
    ("py/legacy_migration.py", "DES.new(", "broken-algorithm", "DES"),
    ("py/legacy_migration.py", "ARC4.new", "broken-algorithm", "RC4"),
    ("py/legacy_migration.py", "OLD_SESSION_IV = ", "weak-iv", "DES-CBC fixed IV"),
    ("py/legacy_migration.py", "ec.SECP192K1()", "short-key", "secp192k1"),
    ("py/legacy_migration.py", "Ed25519PrivateKey.generate", "quantum-risk", "Ed25519"),
    ("py/legacy_migration.py", "Kyber768", "pqc-detected", "Kyber768 (liboqs)"),
    # --- js / ts ---
    ("js/game_auth.js", "CryptoJS.MD5", "broken-algorithm", "MD5"),
    ("js/game_auth.js", "createHash('sha1')", "broken-algorithm", "SHA-1"),
    ("js/game_auth.js", "createCipher('RC4'", "broken-algorithm", "RC4"),
    ("js/game_auth.js", "'aes-256-ecb'", "weak-mode", "AES-ECB"),
    ("js/game_auth.js", "'des-ede3-cbc'", "deprecated-algorithm", "3DES"),
    ("js/game_auth.js", "SESSION_SECRET = ", "hardcoded-secret", "session token secret"),
    ("js/game_auth.js", "TOKEN_IV = ", "weak-iv", "fixed IV literal"),
    ("js/game_auth.js", "Math.random()", "insecure-randomness", "Math.random"),
    ("js/match_tokens.js", "'AES-ECB'", "weak-mode", "AES-ECB (node-forge)"),
    ("js/match_tokens.js", "'bf-cbc'", "deprecated-algorithm", "Blowfish"),
    ("js/match_tokens.js", "ARCADE_SIGNING_KEY = ", "hardcoded-secret", "signing key literal"),
    ("js/match_tokens.js", "GCM_NONCE = ", "weak-iv", "fixed nonce literal"),
    ("js/match_tokens.js", "modulusLength: 1024", "short-key", "RSA-1024"),
    ("js/match_tokens.js", "'secp112r1'", "short-key", "secp112r1"),
    ("js/match_tokens.js", "modulusLength: 2048", "quantum-risk", "RSA-2048"),
    ("js/match_tokens.js", "'ed25519'", "quantum-risk", "Ed25519"),
    ("js/notifications.ts", "RSASSA-PKCS1-v1_5", "quantum-risk", "RSASSA-PKCS1-v1_5"),
    ("js/notifications.ts", "{ name: 'ECDH', namedCurve: 'P-256' }", "quantum-risk", "ECDH P-256"),
    ("js/notifications.ts", "Math.random()", "insecure-randomness", "Math.random"),
    ("js/notifications.ts", "ml_kem768.keypairgen", "pqc-detected", "ML-KEM-768 (@noble/post-quantum)"),
    ("js/notifications.ts", "WRAP_NONCE = ", "weak-iv", "fixed nonce literal"),
    # --- java ---
    ("java/BatchCrypto.java", 'getInstance("MD5")', "broken-algorithm", "MD5"),
    ("java/BatchCrypto.java", '"DES/CBC/PKCS5Padding"', "broken-algorithm", "DES"),
    ("java/BatchCrypto.java", '"DESede/CBC/PKCS5Padding"', "deprecated-algorithm", "3DES"),
    ("java/BatchCrypto.java", '"Blowfish/CFB/NoPadding"', "deprecated-algorithm", "Blowfish"),
    ("java/BatchCrypto.java", 'Cipher.getInstance("AES")', "weak-mode", "AES default ECB"),
    ("java/BatchCrypto.java", "FEED_IV = {", "weak-iv", "fixed IV bytes"),
    ("java/BatchCrypto.java", "LEGACY_HMAC_KEY = ", "hardcoded-secret", "HMAC key literal"),
    ("java/StatementSigner.java", "initialize(1024)", "short-key", "RSA-1024"),
    ("java/StatementSigner.java", "SHA256withRSA", "quantum-risk", "RSA signature"),
    ("java/StatementSigner.java", '"DiffieHellman"', "quantum-risk", "DH"),
    ("java/StatementSigner.java", '"X25519"', "quantum-risk", "X25519"),
    ("java/BatchSeal.java", 'getInstance("SHA-1")', "broken-algorithm", "SHA-1"),
    ("java/BatchSeal.java", "new Random(20110415L)", "insecure-randomness", "java.util.Random"),
    ("java/SecurityConfig.java", "new Md5PasswordEncoder()", "broken-algorithm", "MD5 password encoder"),
    ("java/SecurityConfig.java", "JWT_SIGNING_SECRET = ", "hardcoded-secret", "JWT secret literal"),
    ("java/SecurityConfig.java", "LEGACY_SESSION_IV = {", "weak-iv", "fixed IV bytes"),
    ("java/SecurityConfig.java", 'getInstance("KYBER"', "pqc-detected", "Kyber (Bouncy Castle)"),
    ("java/SecurityConfig.java", "new Random(userId", "insecure-randomness", "java.util.Random"),
    # --- kt ---
    ("kt/CryptoProvider.kt", 'getInstance("MD5")', "broken-algorithm", "MD5"),
    ("kt/CryptoProvider.kt", '"DESede/CBC/PKCS5Padding"', "deprecated-algorithm", "3DES"),
    ("kt/CryptoProvider.kt", '"AES/ECB/PKCS5Padding"', "weak-mode", "AES-ECB"),
    ("kt/CryptoProvider.kt", "FIXED_NONCE = ", "weak-iv", "fixed nonce literal"),
    ("kt/CryptoProvider.kt", "API_SIGNING_SECRET = ", "hardcoded-secret", "signing secret literal"),
    ("kt/CryptoProvider.kt", "Random(0x5EED)", "insecure-randomness", "kotlin.random.Random seeded"),
    ("kt/LegacyBackup.kt", 'getInstance("RC4")', "broken-algorithm", "RC4"),
    ("kt/LegacyBackup.kt", '"Blowfish/CFB/NoPadding"', "deprecated-algorithm", "Blowfish"),
    ("kt/LegacyBackup.kt", "BACKUP_IV = ", "weak-iv", "fixed IV literal"),
    ("kt/LegacyBackup.kt", "initialize(1024)", "short-key", "RSA-1024"),
    ("kt/LegacyBackup.kt", '"secp160r1"', "short-key", "secp160r1"),
    ("kt/LegacyBackup.kt", "SHA256withECDSA", "quantum-risk", "ECDSA signature"),
    ("kt/LegacyBackup.kt", '"ECDH"', "quantum-risk", "ECDH"),
    ("kt/LegacyBackup.kt", '"ML-KEM"', "pqc-detected", "ML-KEM (Bouncy Castle)"),
    # --- go ---
    ("go/tlstool.go", "md5.Sum(", "broken-algorithm", "MD5"),
    ("go/tlstool.go", "rc4.NewCipher", "broken-algorithm", "RC4"),
    ("go/tlstool.go", "des.NewCipher(", "broken-algorithm", "DES"),
    ("go/tlstool.go", "BootstrapperToken = ", "hardcoded-secret", "token literal"),
    ("go/tlstool.go", "mrand.NewSource", "insecure-randomness", "math/rand"),
    ("go/keygen.go", "GenerateKey(rand.Reader, 1024)", "short-key", "RSA-1024"),
    ("go/keygen.go", "elliptic.P192()", "short-key", "P-192"),
    ("go/keygen.go", "GenerateKey(rand.Reader, 4096)", "quantum-risk", "RSA-4096"),
    ("go/keygen.go", "ecdh.X25519()", "quantum-risk", "X25519"),
    ("go/keygen.go", "mlkem.NewDecapsulationKey768", "pqc-detected", "ML-KEM-768 (crypto/mlkem)"),
    ("go/firmware_agent.go", "blowfish.NewCipher", "deprecated-algorithm", "Blowfish"),
    ("go/firmware_agent.go", "agentIV = ", "weak-iv", "fixed IV bytes"),
    ("go/firmware_agent.go", "NewECBDecrypter", "weak-mode", "AES-ECB"),
    ("go/firmware_agent.go", "NewTripleDESCipher", "deprecated-algorithm", "3DES"),
    ("go/firmware_agent.go", '"edge-fleet-iv01"', "weak-iv", "fixed IV literal"),
    ("go/firmware_agent.go", "mrand.Intn(", "insecure-randomness", "math/rand"),
    # --- rs ---
    ("rs/auth.rs", "md5::compute", "broken-algorithm", "MD5"),
    ("rs/auth.rs", "Sha1::new()", "broken-algorithm", "SHA-1"),
    ("rs/auth.rs", "JWT_SIGNING_SECRET: &str", "hardcoded-secret", "signing secret literal"),
    ("rs/auth.rs", "SmallRng::seed_from_u64", "insecure-randomness", "SmallRng seeded"),
    ("rs/legacy_ciphers.rs", "Des::new_from_slice", "broken-algorithm", "DES"),
    ("rs/legacy_ciphers.rs", "TdesEde3::new_from_slice", "deprecated-algorithm", "3DES"),
    ("rs/legacy_ciphers.rs", "Aes128EcbEnc::new_from_slice", "weak-mode", "AES-ECB"),
    ("rs/legacy_ciphers.rs", "SESSION_IV: [u8; 16]", "weak-iv", "fixed IV bytes"),
    ("rs/rotate.rs", "Rsa::generate(2048)", "quantum-risk", "RSA-2048"),
    ("rs/rotate.rs", "P192SigningKey::random", "short-key", "P-192"),
    ("rs/rotate.rs", "Md5::hash", "broken-algorithm", "MD5"),
    ("rs/rotate.rs", "Id::X25519", "quantum-risk", "X25519"),
    ("rs/rotate.rs", "p256::ecdsa::SigningKey::from_bytes", "quantum-risk", "ECDSA P-256"),
    ("rs/rotate.rs", "MlKem768::generate", "pqc-detected", "ML-KEM-768 (ml-kem crate)"),
    # --- cs ---
    ("cs/CryptoService.cs", "MD5.Create()", "broken-algorithm", "MD5"),
    ("cs/CryptoService.cs", "new RC4Engine()", "broken-algorithm", "RC4"),
    ("cs/CryptoService.cs", "new TripleDESCryptoServiceProvider()", "deprecated-algorithm", "3DES"),
    ("cs/CryptoService.cs", "new BlowfishEngine()", "deprecated-algorithm", "Blowfish"),
    ("cs/CryptoService.cs", "aes.Mode = CipherMode.ECB", "weak-mode", "AES-ECB"),
    ("cs/CryptoService.cs", "ExportIv = {", "weak-iv", "fixed IV bytes"),
    ("cs/CryptoService.cs", "LegacySigningKey = ", "hardcoded-secret", "signing key literal"),
    ("cs/ExportKeys.cs", "RSACryptoServiceProvider(1024)", "short-key", "RSA-1024"),
    ("cs/ExportKeys.cs", "nistP192", "short-key", "P-192"),
    ("cs/ExportKeys.cs", "RSACryptoServiceProvider(4096)", "quantum-risk", "RSA-4096"),
    ("cs/ExportKeys.cs", "nistP256", "quantum-risk", "ECDSA P-256"),
    ("cs/ExportKeys.cs", "kyber768", "pqc-detected", "Kyber768 (BouncyCastle.NET)"),
    ("cs/BatchExport.cs", "SHA1.Create()", "broken-algorithm", "SHA-1"),
    ("cs/BatchExport.cs", "new DESCryptoServiceProvider()", "broken-algorithm", "DES"),
    ("cs/BatchExport.cs", "new Random(20110415)", "insecure-randomness", "System.Random"),
    # --- c ---
    ("c/firmware_crypto.c", "EVP_rc4()", "broken-algorithm", "RC4"),
    ("c/firmware_crypto.c", "EVP_aes_128_ecb()", "weak-mode", "AES-ECB"),
    ("c/firmware_crypto.c", "EVP_md5()", "broken-algorithm", "MD5"),
    ("c/firmware_crypto.c", "EVP_sha1()", "broken-algorithm", "SHA-1"),
    ("c/firmware_crypto.c", "boot_key[32]", "hardcoded-secret", "boot key bytes"),
    ("c/firmware_crypto.c", "fixed_nonce[12]", "weak-iv", "fixed nonce bytes"),
    ("c/device_keys.c", "EVP_des_ede3_cbc()", "deprecated-algorithm", "3DES"),
    ("c/device_keys.c", "EVP_des_cbc()", "broken-algorithm", "DES"),
    ("c/device_keys.c", "rand() % 256", "insecure-randomness", "rand()"),
    ("c/device_keys.c", "RSA_generate_key_ex(rsa, 1024", "short-key", "RSA-1024"),
    ("c/device_keys.c", "NID_secp112r1", "short-key", "secp112r1"),
    ("c/enrollment.c", "EVP_PKEY_X25519", "quantum-risk", "X25519"),
    ("c/enrollment.c", "OQS_KEM_new(", "pqc-detected", "Kyber768 (liboqs)"),
    ("c/secureboot.c", "stage_key[16]", "hardcoded-secret", "stage key bytes"),
    ("c/secureboot.c", "mbedtls_aes_crypt_ecb", "weak-mode", "AES-ECB"),
    ("c/secureboot.c", "mbedtls_des3_set3key_enc", "deprecated-algorithm", "3DES"),
    ("c/secureboot.c", "mbedtls_des_setkey", "broken-algorithm", "DES"),
    ("c/secureboot.c", "vendor_iv[8]", "weak-iv", "fixed IV bytes"),
    # --- php ---
    ("php/legacy_portal.php", "return md5(", "broken-algorithm", "MD5"),
    ("php/legacy_portal.php", "return sha1(", "broken-algorithm", "SHA-1"),
    ("php/legacy_portal.php", "new RC4()", "broken-algorithm", "RC4"),
    ("php/legacy_portal.php", "'aes-128-ecb'", "weak-mode", "AES-ECB"),
    ("php/legacy_portal.php", "'f0e1d2c3b4a59687'", "weak-iv", "fixed IV literal"),
    ("php/legacy_portal.php", "LEGACY_PORTAL_KEY = ", "hardcoded-secret", "key literal"),
    ("php/legacy_portal.php", "LEGACY_PORTAL_IV = ", "weak-iv", "fixed IV literal"),
    ("php/legacy_portal.php", "mt_rand(", "insecure-randomness", "mt_rand"),
    ("php/legacy_portal.php", "uniqid(", "insecure-randomness", "uniqid"),
    ("php/portal_ciphers.php", "new DES()", "broken-algorithm", "DES"),
    ("php/portal_ciphers.php", "new TripleDES()", "deprecated-algorithm", "3DES"),
    ("php/portal_keys.php", "RSA::createKey(1024", "short-key", "RSA-1024"),
    ("php/portal_keys.php", "RSA::createKey(2048", "quantum-risk", "RSA-2048"),
    ("php/portal_keys.php", "'secp112r2'", "short-key", "secp112r2"),
    ("php/portal_keys.php", "'prime256v1'", "quantum-risk", "ECDSA P-256"),
    ("php/portal_keys.php", "ED25519 $key", "quantum-risk", "Ed25519"),
    ("php/ExportJob.php", "new Blowfish()", "deprecated-algorithm", "Blowfish"),
    ("php/ExportJob.php", "ARCHIVE_SECRET = ", "hardcoded-secret", "archive key literal"),
    ("php/ExportJob.php", "hash('sha1'", "broken-algorithm", "SHA-1"),
    ("php/ExportJob.php", "uniqid(", "insecure-randomness", "uniqid"),
    # --- rb ---
    ("rb/session_auth.rb", "Digest::MD5", "broken-algorithm", "MD5"),
    ("rb/session_auth.rb", "Digest::SHA1", "broken-algorithm", "SHA-1"),
    ("rb/session_auth.rb", "'rc4'", "broken-algorithm", "RC4"),
    ("rb/session_auth.rb", "'des3'", "deprecated-algorithm", "3DES"),
    ("rb/session_auth.rb", "'aes-256-ecb'", "weak-mode", "AES-ECB"),
    ("rb/session_auth.rb", "HMAC_SECRET = ", "hardcoded-secret", "HMAC secret literal"),
    ("rb/session_auth.rb", "SESSION_IV = ", "weak-iv", "fixed IV literal"),
    ("rb/session_auth.rb", "rand(36)", "insecure-randomness", "Kernel#rand"),
    ("rb/player_keys.rb", "RSA.new(1024)", "short-key", "RSA-1024"),
    ("rb/player_keys.rb", "'secp112r1'", "short-key", "secp112r1"),
    ("rb/player_keys.rb", "RSA.new(4096)", "quantum-risk", "RSA-4096"),
    ("rb/player_keys.rb", "'prime256v1'", "quantum-risk", "ECDSA P-256"),
    ("rb/player_keys.rb", "SigningKey.generate", "quantum-risk", "Ed25519 (RbNaCl)"),
    ("rb/player_keys.rb", "PKey::DH.new", "quantum-risk", "DH-2048"),
]

# (file, anchor)
CLEANS = [
    ("py/iot_firmware_updater.py", "MODERN_DIGEST = SHA256.new"),
    ("py/iot_firmware_updater.py", "key.size_in_bits() < 2048"),
    ("py/records_export.py", "secrets.token_urlsafe"),
    ("py/records_export.py", "os.urandom(16)"),
    ("py/records_export.py", "hashlib.pbkdf2_hmac"),
    ("js/game_auth.js", "createHmac('sha256'"),
    ("js/game_auth.js", "crypto.randomBytes(32)"),
    ("js/match_tokens.js", "modulusLength < 2048"),
    ("js/match_tokens.js", "'aes-256-gcm'"),
    ("js/notifications.ts", "crypto.subtle.encrypt({ name: 'AES-GCM'"),
    ("js/notifications.ts", "crypto.subtle.digest('SHA-256'"),
    ("js/notifications.ts", "deriveBits({ name: 'PBKDF2'"),
    ("java/BatchCrypto.java", 'getInstance("HmacSHA256")'),
    ("java/StatementSigner.java", "new SecureRandom()"),
    ("java/BatchSeal.java", 'getInstance("AES/GCM/NoPadding")'),
    ("java/BatchSeal.java", "modulusBits < 2048"),
    ("java/SecurityConfig.java", "new BCryptPasswordEncoder(12)"),
    ("java/SecurityConfig.java", "return new SecureRandom()"),
    ("kt/CryptoProvider.kt", '"AES/GCM/NoPadding"'),
    ("kt/CryptoProvider.kt", "generateSeed(32)"),
    ("kt/CryptoProvider.kt", 'getInstance("SHA-256")'),
    ("kt/CryptoProvider.kt", "modulusBits >= 2048"),
    ("go/tlstool.go", "sha256.Sum256("),
    ("go/tlstool.go", "bits < 2048"),
    ("go/keygen.go", "rand.Read(seed)"),
    ("go/keygen.go", "aes.NewCipher(key)"),
    ("go/keygen.go", "cipher.NewGCM(block)"),
    ("go/keygen.go", "sha256.Sum256(ticket)"),
    ("rs/auth.rs", "bits < 2048"),
    ("rs/auth.rs", "Sha256::new()"),
    ("rs/auth.rs", "ChaCha20Poly1305::new"),
    ("rs/rotate.rs", "aes_256_gcm()"),
    ("rs/rotate.rs", "argon2::hash_password_into"),
    ("cs/ExportKeys.cs", "new AesGcm(key)"),
    ("cs/ExportKeys.cs", "RandomNumberGenerator.GetBytes"),
    ("cs/ExportKeys.cs", "modulusBits < 2048"),
    ("cs/BatchExport.cs", "SHA256.HashData"),
    ("cs/BatchExport.cs", "modulusBits < 2048"),
    ("c/firmware_crypto.c", "EVP_sha256()"),
    ("c/firmware_crypto.c", "RAND_bytes(out, len)"),
    ("c/enrollment.c", "randombytes_buf"),
    ("c/enrollment.c", "crypto_secretbox_easy"),
    ("c/secureboot.c", "mbedtls_ctr_drbg_random"),
    ("php/portal_ciphers.php", "random_bytes(16)"),
    ("php/portal_ciphers.php", "openssl_random_pseudo_bytes"),
    ("php/portal_ciphers.php", "'aes-256-gcm'"),
    ("php/portal_keys.php", "$bits < 2048"),
    ("php/portal_keys.php", "hash_pbkdf2('sha256'"),
    ("php/ExportJob.php", "hash('sha256'"),
    ("rb/session_auth.rb", "'aes-256-gcm'"),
    ("rb/session_auth.rb", "SecureRandom.hex"),
    ("rb/player_keys.rb", "num_bits < 2048"),
    ("rb/player_keys.rb", "SecretBox.new"),
    ("rb/player_keys.rb", "Digest::SHA256"),
]


def find_line(rel: str, anchor: str) -> tuple[int, str]:
    lines = (ROOT / rel).read_text().splitlines()
    hits = [(i + 1, line) for i, line in enumerate(lines) if anchor in line]
    if len(hits) != 1:
        raise SystemExit(f"ERROR: {rel}: anchor {anchor!r} matched {len(hits)} lines")
    return hits[0]


def main() -> None:
    expects = []
    for rel, anchor, category, algorithm in EXPECTS:
        line, text = find_line(rel, anchor)
        expects.append((rel, line, category, algorithm))
        print(f"expect {rel}:{line} [{category}] {algorithm}")
        print(f"       {text.strip()}")
    cleans = []
    for rel, anchor in CLEANS:
        line, text = find_line(rel, anchor)
        cleans.append((rel, line))
        print(f"clean  {rel}:{line}")
        print(f"       {text.strip()}")

    by_lang = Counter(rel.split("/")[0] for rel, *_ in expects)
    by_cat = Counter(cat for _, _, cat, _ in expects)
    print(f"\nexpect total: {len(expects)}  clean total: {len(cleans)}")
    print("expect per language:", dict(sorted(by_lang.items())))
    print("expect per category:", dict(sorted(by_cat.items())))
    clean_by_lang = Counter(rel.split("/")[0] for rel, _ in cleans)
    print("clean per language:", dict(sorted(clean_by_lang.items())))
    cats_by_lang: dict[str, set[str]] = {}
    for rel, _, cat, _ in expects:
        cats_by_lang.setdefault(rel.split("/")[0], set()).add(cat)
    short = {lang: cats for lang, cats in cats_by_lang.items() if len(cats) < 6}
    print("languages covering fewer than 6 categories:", short or "none")

    if len(expects) < 150:
        raise SystemExit("ERROR: fewer than 150 expects")
    if min(by_lang.values()) < 12:
        raise SystemExit("ERROR: some language has fewer than 12 expects")
    if len(cleans) < 50:
        raise SystemExit("ERROR: fewer than 50 cleans")

    expects.sort(key=lambda e: (e[0], e[1]))
    cleans.sort(key=lambda e: (e[0], e[1]))
    out = []
    for rel, line, category, algorithm in expects:
        out.append(
            "[[expect]]\n"
            f'file = "{rel}"\n'
            f"line = {line}\n"
            f'category = "{category}"\n'
            f'algorithm = "{algorithm}"\n'
        )
    for rel, line in cleans:
        out.append(f'[[clean]]\nfile = "{rel}"\nline = {line}\n')
    (ROOT / "labels.toml").write_text("\n".join(out))
    print(f"\nwrote {ROOT / 'labels.toml'}")


if __name__ == "__main__":
    main()
