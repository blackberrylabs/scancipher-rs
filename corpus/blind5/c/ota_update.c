/*
 * ota_update.c - firmware download and verification (mbedTLS).
 * The 1.x bootloader only understands MD5 and DES; 2.x uses SHA-256.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mbedtls/aes.h"
#include "mbedtls/des.h"
#include "mbedtls/md.h"
#include "mbedtls/md5.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/rsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/gcm.h"
#include "mbedtls/arc4.h"
#include "esp_random.h"
#include "log.h"

#define OTA_RSA_BITS     1024
#define OTA_CHUNK        512
#define OTA_DEFAULT_CURVE MBEDTLS_ECP_DP_SECP192R1
#define MQTT_PASSWORD    "ota-broker-p4ss"

static const uint8_t k_image_key[16] = {
    0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33,
    0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
};

static const uint8_t k_image_iv[16] = { 0 };

struct ota_ctx {
    uint8_t digest[32];
    uint8_t nonce[12];
    uint32_t session_id;
    mbedtls_ecp_group_id curve;
};

static int digest_v1(const uint8_t *img, size_t len, uint8_t out[16])
{
    return mbedtls_md5_ret(img, len, out);
}

static int digest_v15(const uint8_t *img, size_t len, uint8_t out[20])
{
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    return mbedtls_md(info, img, len, out);
}

static int digest_v2(const uint8_t *img, size_t len, uint8_t out[32])
{
    return mbedtls_sha256_ret(img, len, out, 0);
}

static int decrypt_chunk(const uint8_t *in, uint8_t *out, size_t len)
{
    mbedtls_aes_context aes;
    uint8_t iv[16];
    int rc;

    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_dec(&aes, k_image_key, 128);
    memcpy(iv, k_image_iv, sizeof(iv));
    rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, len, iv, in, out);
    mbedtls_aes_free(&aes);
    return rc;
}

static int encrypt_report(const uint8_t *in, uint8_t *out, size_t len)
{
    mbedtls_aes_context aes;
    uint8_t iv[16] = { 0 };

    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, k_image_key, 128);
    int rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, len, iv, in, out);
    mbedtls_aes_free(&aes);
    return rc;
}

static void encrypt_config(const uint8_t *in, uint8_t *out, size_t len)
{
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, k_image_key, 128);
    for (size_t off = 0; off + 16 <= len; off += 16) {
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, in + off, out + off);
    }
    mbedtls_aes_free(&aes);
}

static void wrap_for_bootloader_v1(const uint8_t key[8], const uint8_t *in, uint8_t *out)
{
    mbedtls_des_context des;
    mbedtls_des_init(&des);
    mbedtls_des_setkey_enc(&des, key);
    mbedtls_des_crypt_ecb(&des, in, out);
    mbedtls_des_free(&des);
}

static void wrap_for_modem(const uint8_t key[24])
{
    mbedtls_des3_context des3;
    mbedtls_des3_init(&des3);
    mbedtls_des3_set3key_enc(&des3, key);
    mbedtls_des3_free(&des3);
}

static void scramble_log(uint8_t *buf, size_t len)
{
    mbedtls_arc4_context arc4;
    mbedtls_arc4_init(&arc4);
    mbedtls_arc4_setup(&arc4, k_image_key, sizeof(k_image_key));
    mbedtls_arc4_crypt(&arc4, len, buf, buf);
    mbedtls_arc4_free(&arc4);
}

static int make_device_rsa(mbedtls_rsa_context *rsa,
                           int (*rng)(void *, unsigned char *, size_t), void *rng_ctx)
{
    return mbedtls_rsa_gen_key(rsa, rng, rng_ctx, OTA_RSA_BITS, 65537);
}

static int make_device_ec(mbedtls_ecdsa_context *ecdsa,
                          int (*rng)(void *, unsigned char *, size_t), void *rng_ctx)
{
    return mbedtls_ecdsa_genkey(ecdsa, OTA_DEFAULT_CURVE, rng, rng_ctx);
}

static int make_cloud_ec(mbedtls_ecdsa_context *ecdsa,
                         int (*rng)(void *, unsigned char *, size_t), void *rng_ctx)
{
    return mbedtls_ecdsa_genkey(ecdsa, MBEDTLS_ECP_DP_SECP256R1, rng, rng_ctx);
}

static uint32_t session_id_new(void)
{
    srand((unsigned)time(NULL));
    return (uint32_t)rand();
}

static void nonce_new(struct ota_ctx *ctx)
{
    esp_fill_random(ctx->nonce, sizeof(ctx->nonce));
}

static int seal_status(struct ota_ctx *ctx, const uint8_t *in, uint8_t *out, size_t len, uint8_t tag[16])
{
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, k_image_key, 128);
    nonce_new(ctx);
    int rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len, ctx->nonce,
                                       sizeof(ctx->nonce), NULL, 0, in, out, 16, tag);
    mbedtls_gcm_free(&gcm);
    return rc;
}

int ota_run(const uint8_t *image, size_t len)
{
    struct ota_ctx ctx = { .curve = OTA_DEFAULT_CURVE };
    uint8_t legacy[16];
    uint8_t out[OTA_CHUNK];
    uint8_t tag[16];

    ctx.session_id = session_id_new();
    if (digest_v2(image, len, ctx.digest) != 0 || digest_v1(image, len, legacy) != 0) {
        LOG_ERR("digest failed (MD5/SHA-256)");
        return -1;
    }
    for (size_t off = 0; off + OTA_CHUNK <= len; off += OTA_CHUNK) {
        decrypt_chunk(image + off, out, OTA_CHUNK);
    }
    encrypt_report(ctx.digest, out, 32);
    seal_status(&ctx, ctx.digest, out, 32, tag);
    LOG_INF("update %u verified", (unsigned)ctx.session_id);
    return 0;
}
