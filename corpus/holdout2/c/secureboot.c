/* Secure boot chain verification, shared with the bootloader. */
#include <mbedtls/aes.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/des.h>

static unsigned char stage_key[16] = {
    0x90, 0x2d, 0xab, 0x98, 0x6f, 0x0b, 0xc5, 0x45,
    0xd1, 0x77, 0x30, 0xe2, 0x5a, 0x8c, 0x13, 0xfb
};
static unsigned char vendor_iv[8] = { 0x7d, 0x33, 0x1a, 0x08, 0x6f, 0xc1, 0x59, 0xb2 };

static int decrypt_stage(unsigned char *block, const unsigned char *key)
{
    mbedtls_aes_context aes;
    mbedtls_aes_setkey_dec(&aes, key, 128);
    return mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, block, block);
}

static int seal_vendor_block(const unsigned char *input, unsigned char *output,
                             const unsigned char *key3)
{
    mbedtls_des3_context ctx;
    mbedtls_des3_set3key_enc(&ctx, key3);
    return mbedtls_des3_crypt_cbc(&ctx, MBEDTLS_DES_ENCRYPT, 8, vendor_iv, input, output);
}

static int seal_pin_block(const unsigned char *input, unsigned char *output,
                          const unsigned char *key)
{
    mbedtls_des_context ctx;
    mbedtls_des_setkey(&ctx, key);
    return mbedtls_des_crypt_ecb(&ctx, input, output);
}

static int random_challenge(unsigned char *out, size_t len)
{
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ctr_drbg_init(&drbg);
    return mbedtls_ctr_drbg_random(&drbg, out, len) == 0 ? 0 : -1;
}
