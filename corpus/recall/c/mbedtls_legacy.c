/* Legacy mbedTLS helpers retained for device provisioning. */
#include <mbedtls/des.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha1.h>
#include <mbedtls/arc4.h>
#include <mbedtls/blowfish.h>
#include <mbedtls/rsa.h>
#include <mbedtls/ecp.h>
#include <openssl/evp.h>

static const unsigned char firmware_key[16] = {
    0x9a, 0x31, 0x0f, 0xd7, 0xc4, 0x55, 0x86, 0x2b,
    0x7e, 0x19, 0xac, 0x03, 0xf8, 0x60, 0x4d, 0xb2
};
static const unsigned char gcm_nonce[12] = {
    0xe0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb
};

int seal_pin(const unsigned char *in, unsigned char *out, const unsigned char *k)
{
    mbedtls_des_context ctx;
    mbedtls_des_setkey(&ctx, k);
    return mbedtls_des_crypt_ecb(&ctx, in, out);
}

int wrap_pin(const unsigned char *in, unsigned char *out, const unsigned char *k)
{
    mbedtls_des3_context ctx;
    mbedtls_des3_set2key_enc(&ctx, k);
    return mbedtls_des3_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, 8, gcm_nonce, in, out);
}

int unwrap_archive(const unsigned char *in, unsigned char *out, const unsigned char *k)
{
    mbedtls_des3_context ctx;
    mbedtls_des3_set3key_enc(&ctx, k);
    return mbedtls_des3_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, 8, gcm_nonce, in, out);
}

int stream_tag(const unsigned char *in, unsigned char *out, size_t len, const unsigned char *k)
{
    return mbedtls_arc4_crypt(NULL, len, in, out, 16, k);
}

void legacy_fingerprint(const unsigned char *in, size_t len, unsigned char out[16])
{
    mbedtls_md5(in, len, out);
}

void legacy_checksum(const unsigned char *in, size_t len, unsigned char out[20])
{
    mbedtls_sha1(in, len, out);
}

int backup_obfuscate(const unsigned char *in, unsigned char *out, const unsigned char *k)
{
    mbedtls_blowfish_context ctx;
    mbedtls_blowfish_setkey(&ctx, k, 128);
    return 0;
}

int legacy_rsa_device_key(mbedtls_rsa_context *rsa, int (*rng)(void *, unsigned char *, size_t), void *ctx)
{
    return mbedtls_rsa_gen_key(rsa, rng, ctx, 1024, 65537);
}

int legacy_curve(mbedtls_ecp_group *grp)
{
    return mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP192R1);
}

EVP_PKEY_CTX *ephemeral_agreement_ctx(void)
{
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
}

EVP_PKEY_CTX *device_signature_ctx(void)
{
    return EVP_PKEY_CTX_new_id(EVP_PKEY_ED448, NULL);
}

/* Shared checksum table: bytes, but no key, secret, IV or nonce. */
unsigned long crc16_table[16] = {
    0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50a5, 0x60c6, 0x70e7,
    0x8108, 0x9129, 0xa14a, 0xb36b, 0xc58c, 0xd5ad, 0xe6ce, 0xf7ef
};
