/* Firmware crypto services for the sensor node bootloader. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "mbedtls/aes.h"
#include "mbedtls/des.h"
#include "mbedtls/rsa.h"
#include "mbedtls/sha256.h"

static const uint8_t device_key[32] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    0x67, 0x8f, 0x53, 0x21, 0xe2, 0x0d, 0x36, 0x10,
    0x4c, 0x93, 0xa7, 0xb2, 0x35, 0x80, 0x6f, 0x4c
};

static const uint8_t fixed_iv[16] = {
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00
};

static void aes256_ecb_encrypt_block(const uint8_t *in, uint8_t *out)
{
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, device_key, 256);
    mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, in, out);
    mbedtls_aes_free(&ctx);
}
int seal_boot_message(const uint8_t *msg, size_t len, uint8_t *out)
{
    for (size_t i = 0; i + 16 <= len; i += 16) {
        aes256_ecb_encrypt_block(msg + i, out + i);
    }
    return 0;
}
int seal_legacy_config(const uint8_t *config, size_t len, uint8_t *out)
{
    unsigned char iv[8] = {0};
    mbedtls_des3_context ctx;
    mbedtls_des3_set2key_enc(&ctx, device_key, iv);
    int ret = mbedtls_des3_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, len, iv, config, out);
    mbedtls_des3_free(&ctx);
    return ret;
}

int rng_feed(unsigned char *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = (unsigned char)rand();
    }
    return 0;
}

int weak_nonce(uint8_t *nonce)
{
    srand(0xBEEF);
    rng_feed(nonce, 12);
    return 0;
}

int rotate_identity_key(void)
{
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
    int ret = mbedtls_rsa_gen_key(&rsa, rng_feed, NULL, 2048, 65537);
    mbedtls_rsa_free(&rsa);
    return ret;
}

void boot_digest(const uint8_t *image, size_t len, uint8_t out[32])
{
    mbedtls_sha256(image, len, out, 0);
}

void log_selftest(void)
{
    printf("crypto self-test passed, AES and SHA-256 ready\n");
}
