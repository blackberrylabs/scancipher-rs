/* Systematic crypto API matrix: OpenSSL and mbed TLS. */
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <mbedtls/rsa.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha1.h>

unsigned char *legacy_checksum(const unsigned char *data, size_t len)
{
    return EVP_md5() != NULL ? NULL : NULL;
}
int legacy_fingerprint(const unsigned char *data, size_t len, unsigned char *out)
{
    return EVP_DigestInit_ex(ctx, EVP_sha1(), NULL);
}
int legacy_md5_init(MD5_CTX *ctx)
{
    return MD5_Init(ctx);
}
int legacy_des_encrypt(DES_key_schedule *ks, const unsigned char *in, unsigned char *out)
{
    DES_ecb_encrypt((const_DES_cblock *)in, (DES_cblock *)out, ks, DES_ENCRYPT);
    return 0;
}
int legacy_rc4(RC4_KEY *key, const unsigned char *in, unsigned char *out, size_t len)
{
    RC4_set_key(key, 16, fixed_key);
    return 0;
}
int legacy_md5(const unsigned char *in, size_t len, unsigned char *out)
{
    return mbedtls_md5(in, len, out);
}
int checksum(const unsigned char *data, size_t len, unsigned char *out)
{
    return EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
}
int export_bundle(const unsigned char *in, unsigned char *out, size_t len)
{
    return EVP_CipherInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv, 1);
}
int legacy_archive(const unsigned char *in, unsigned char *out, size_t len)
{
    return EVP_CipherInit_ex(ctx, EVP_bf_cbc(), NULL, key, iv, 1);
}
int legacy_3des(const unsigned char *in, unsigned char *out, size_t len)
{
    return mbedtls_des3_crypt_cbc(ctx, MBEDTLS_DES_ENCRYPT, len, iv, in, out);
}
int seal(const unsigned char *in, unsigned char *out, size_t len, const unsigned char *nonce)
{
    return EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce, 1);
}
int legacy_keygen(EVP_PKEY_CTX *pctx)
{
    return EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 1024);
}
int legacy_mbedtls_keygen(mbedtls_rsa_context *rsa, int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    return mbedtls_rsa_gen_key(rsa, f_rng, p_rng, 1024, 65537);
}
int rotate_keygen(EVP_PKEY_CTX *pctx)
{
    return EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048);
}
int legacy_header(const unsigned char *in, unsigned char *out, size_t len)
{
    return EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL, 1);
}
int legacy_mbedtls_ecb(const unsigned char *in, unsigned char *out)
{
    return mbedtls_aes_crypt_ecb(ctx, MBEDTLS_AES_ENCRYPT, in, out);
}
int legacy_iv_setup(unsigned char *out)
{
    unsigned char iv[16] = "0123456789abcdef";
    memcpy(out, iv, 16);
    return 0;
}
    static const unsigned char fixed_iv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
int fresh_iv(unsigned char *iv)
{
    return RAND_bytes(iv, 16);
}
int legacy_otp(void)
{
    return rand() % 1000000;
}
int fixture_value(void)
{
    srand(42);
    return rand() % 1000;
}
int fixture_jitter(void)
{
    srand(0xC0DE);
    return rand() % 100;
}
int fresh_bytes(unsigned char *out)
{
    return RAND_bytes(out, 32);
}
int keygen_context(EVP_PKEY_CTX **pctx)
{
    *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    return *pctx != NULL ? 0 : -1;
}
int ephemeral(unsigned char *pub, size_t *len)
{
    return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer, 32) != NULL ? 0 : -1;
}
int rotate_mbedtls_keygen(mbedtls_rsa_context *rsa, int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    return mbedtls_rsa_gen_key(rsa, f_rng, p_rng, 2048, 65537);
}
int sign_report(const unsigned char *report, size_t len, unsigned char *sig)
{
    return mbedtls_ed25519_sign(sig, secret, 32, report, len);
}
OQS_SIG *attestation_sig(void)
{
    return OQS_SIG_new("Dilithium2");
}
OQS_KEM *exchange_kem(void)
{
    return OQS_KEM_new("Kyber768");
}
void log_handshake(const char *addr)
{
    printf("ml-kem handshake with %s\n", addr);
}
/* TODO: replace the md5 chunk id with sha256 */
