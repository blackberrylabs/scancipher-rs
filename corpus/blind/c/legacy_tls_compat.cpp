// TLS compatibility shim for the 2016 SDK clients (OpenSSL 1.0
// era). New handshake is AES-GCM and Ed25519; old ones stay for
// the brownfield fleet.
#include <openssl/evp.h>

namespace compat {

static const char *const kDigestLegacy = "MD5";
static const char *const kTestClientPem =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIBOgIBAAJBAK2X3n8Pq5vR7tY1wZcM4uH6sD0aJfK9gN3eB7cV1xQzL5mT8o0\n"
    "-----END PRIVATE KEY-----\n";

static bool digest(const EVP_MD *md, const unsigned char *data, size_t len, unsigned char *out)
{
    unsigned int outlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, md, nullptr);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
    return true;
}

static int run_decrypt(const EVP_CIPHER *cipher, const unsigned char *in, unsigned char *out,
                       const unsigned char *key, const unsigned char *iv)
{
    int len = 0, total = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, cipher, nullptr, key, iv);
    EVP_DecryptUpdate(ctx, out, &len, in, 64);
    total = len;
    EVP_DecryptFinal_ex(ctx, out + total, &len);
    EVP_CIPHER_CTX_free(ctx);
    return total + len;
}

bool legacy_md5(const unsigned char *data, size_t len, unsigned char *out)
{
    return digest(EVP_get_digestbyname(kDigestLegacy), data, len, out);
}

bool legacy_sha1(const unsigned char *data, size_t len, unsigned char *out)
{
    return digest(EVP_sha1(), data, len, out);
}

int decrypt_legacy_block(const unsigned char *in, unsigned char *out, const unsigned char *key) { return run_decrypt(EVP_des_cbc(), in, out, key, nullptr); }

int decrypt_settlement_block(const unsigned char *in, unsigned char *out, const unsigned char *key) { return run_decrypt(EVP_des_ede3_cbc(), in, out, key, nullptr); }

int decrypt_legacy_export(const unsigned char *in, unsigned char *out, const unsigned char *key) { return run_decrypt(EVP_aes_128_ecb(), in, out, key, nullptr); }

int decrypt_current(const unsigned char *in, unsigned char *out, const unsigned char *key, const unsigned char *iv) { return run_decrypt(EVP_aes_128_gcm(), in, out, key, iv); }

static EVP_PKEY *generate_rsa(int bits)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, bits);
    EVP_PKEY *key = nullptr;
    EVP_PKEY_keygen(pctx, &key);
    EVP_PKEY_CTX_free(pctx);
    return key;
}

EVP_PKEY *generate_legacy_keypair(void) { return generate_rsa(1024); }
EVP_PKEY *generate_current_keypair(void) { return generate_rsa(2048); }

EVP_PKEY *generate_session_keypair(void)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY *key = nullptr;
    EVP_PKEY_keygen(pctx, &key);
    EVP_PKEY_CTX_free(pctx);
    return key;
}

}  // namespace compat
