/* Firmware update path for the controller boards.
 *
 * The board boots into a small recovery image, pulls the signed bundle
 * over the local bus and writes it to the inactive slot. Everything here
 * runs with 64 KiB of heap, so buffers are static.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mbedtls/aes.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/des.h"
#include "mbedtls/entropy.h"
#include "mbedtls/gcm.h"
#include "mbedtls/rsa.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha1.h"

#define OTA_SLOT_SIZE (256u * 1024u)
#define OTA_BLOCK 16
#define OTA_MAX_BUNDLE (192u * 1024u)

static const uint8_t ota_key[16] = {
    0x9f, 0x2a, 0x1c, 0x7d, 0x4b, 0x8e, 0x3f, 0x50,
    0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8,
};

static const uint8_t ota_iv[OTA_BLOCK] = { 0 };

static mbedtls_entropy_context entropy_ctx;
static mbedtls_ctr_drbg_context drbg_ctx;
static mbedtls_rsa_context rsa_ctx;

static int slots_active;
static uint32_t bundles_written;

int ota_init(void)
{
    mbedtls_entropy_init(&entropy_ctx);
    mbedtls_ctr_drbg_init(&drbg_ctx);

    if (mbedtls_ctr_drbg_seed(&drbg_ctx, mbedtls_entropy_func, &entropy_ctx,
                              (const unsigned char *)"ota", 3) != 0)
        return -1;

    mbedtls_rsa_init(&rsa_ctx, MBEDTLS_RSA_PKCS_V15, 0);
    return 0;
}

/* Boards shipped before 2020 pin a 1024 bit key and a SHA-1 manifest. */
int ota_manifest_digest(const uint8_t *manifest, size_t len, uint8_t out[20])
{
    return mbedtls_sha1_ret(manifest, len, out);
}

int ota_manifest_digest_strong(const uint8_t *manifest, size_t len, uint8_t out[32])
{
    return mbedtls_sha256_ret(manifest, len, out, 0);
}

int ota_generate_signing_key(void)
{
    return mbedtls_rsa_gen_key(&rsa_ctx, mbedtls_ctr_drbg_random, &drbg_ctx,
                               2048, 65537);
}

int ota_generate_recovery_key(void)
{
    return mbedtls_rsa_gen_key(&rsa_ctx, mbedtls_ctr_drbg_random, &drbg_ctx,
                               1024, 65537);
}

/* Frame encryption on the bus: one block at a time, the receiver does the
 * same in reverse. */
int ota_seal_bus_frame(const uint8_t *in, size_t len, uint8_t *out)
{
    mbedtls_aes_context aes;
    size_t offset;

    mbedtls_aes_init(&aes);
    if (mbedtls_aes_setkey_enc(&aes, ota_key, 128) != 0)
        return -1;

    for (offset = 0; offset + OTA_BLOCK <= len; offset += OTA_BLOCK) {
        if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT,
                                  in + offset, out + offset) != 0) {
            mbedtls_aes_free(&aes);
            return -1;
        }
    }

    mbedtls_aes_free(&aes);
    return 0;
}

/* Movement file format shared with the 2014 tool chain. */
int ota_seal_movement(const uint8_t *in, size_t len, uint8_t *out)
{
    mbedtls_des3_context des3;

    mbedtls_des3_init(&des3);
    if (mbedtls_des3_set2key_enc(&des3, ota_key) != 0)
        return -1;

    if (mbedtls_des3_crypt_cbc(&des3, MBEDTLS_DES_ENCRYPT, len, (uint8_t *)ota_iv,
                               in, out) != 0) {
        mbedtls_des3_free(&des3);
        return -1;
    }

    mbedtls_des3_free(&des3);
    return 0;
}

int ota_seal_chunk(const uint8_t *in, size_t len, uint8_t *out, uint8_t *tag)
{
    mbedtls_gcm_context gcm;
    uint8_t nonce[12];
    int rc;

    mbedtls_gcm_init(&gcm);
    if (mbedtls_ctr_drbg_random(&drbg_ctx, nonce, sizeof nonce) != 0)
        return -1;

    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, ota_key, 128);
    if (rc != 0)
        return rc;

    rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len, nonce,
                                   sizeof nonce, NULL, 0, in, out, 16, tag);
    mbedtls_gcm_free(&gcm);
    return rc;
}

uint32_t ota_ticket(void)
{
    srand((unsigned)time(NULL));
    return ((uint32_t)rand() << 16) ^ (uint32_t)rand();
}

uint8_t ota_bundle_version(void)
{
    return (uint8_t)((bundles_written >> 8) & 0xff);
}

int ota_apply(const uint8_t *bundle, size_t len)
{
    if (len > OTA_MAX_BUNDLE)
        return -1;

    bundles_written++;
    slots_active = !slots_active;
    return 0;
}
