/*
 * Firmware for the ACME field sensor node.
 * Radio link uses the 2016 link profile; the uplink telemetry path
 * is being migrated to the hybrid scheme (MSP-118).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "mbedtls/blowfish.h"
#include "mbedtls/des.h"
#include "mbedtls/eddsa.h"
#include "mbedtls/md5.h"
#include "mbedtls/rsa.h"
#include "mbedtls/sha256.h"

#include "oqs/sig.h"

static const unsigned char link_key[8] = {
    0x1f, 0x8a, 0x42, 0x6d, 0x33, 0xc9, 0x07, 0x5e
};

static const unsigned char radio_nonce[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

static const char *telemetry_token = "node-telemetry-token-77c3";

/* Provisioned at manufacture time; defined in node_identity.c. */
extern const unsigned char node_identity_secret[32];
extern const unsigned char node_pq_secret_key[4000];
extern int sensor_rng_cb(void *ctx, unsigned char *out, size_t len);

/* Radio frames are 8-byte blocks with no chaining, per link spec. */
int radio_encrypt_frame(const unsigned char *in, unsigned char *out, size_t blocks)
{
    mbedtls_des_context ctx;
    mbedtls_des_init(&ctx);
    mbedtls_des_setkey_enc(&ctx, link_key);
    for (size_t i = 0; i < blocks; i++) {
        mbedtls_des_crypt_ecb(&ctx, in + i * 8, out + i * 8);
    }
    mbedtls_des_free(&ctx);
    return 0;
}

int radio_encrypt_batch(const unsigned char *in, unsigned char *out, size_t len)
{
    mbedtls_blowfish_context ctx;
    mbedtls_blowfish_init(&ctx);
    mbedtls_blowfish_setkey(&ctx, link_key, 64);
    int ret = mbedtls_blowfish_crypt_cbc(&ctx, MBEDTLS_BLOWFISH_ENCRYPT, len,
                                         (unsigned char *)radio_nonce, in, out);
    mbedtls_blowfish_free(&ctx);
    return ret;
}

int sensor_digest_md5(const unsigned char *reading, size_t len, unsigned char out[16])
{
    mbedtls_md5(reading, len, out);
    return 0;
}

int sensor_digest_sha256(const unsigned char *reading, size_t len, unsigned char out[32])
{
    mbedtls_sha256(reading, len, out, 0);
    return 0;
}

/* Keepalive jitter; clock-based so neighbours de-synchronise slowly. */
unsigned int keepalive_jitter(void)
{
    srand((unsigned int)time(NULL));
    return (unsigned int)(rand() % 32);
}

/* Signs the daily device report with the factory identity key. */
int sign_report(const unsigned char *report, size_t len, unsigned char sig[64])
{
    int ret = mbedtls_ed25519_sign(sig, node_identity_secret, 32, report, len);
    return ret;
}

/* Signs the boot attestation blob (Dilithium2 via liboqs). */
int sign_attestation(const unsigned char *blob, size_t len, unsigned char *sig_out, size_t sig_cap)
{
    OQS_SIG *sig = OQS_SIG_new("Dilithium2");
    if (sig == NULL || sig_cap < sig->length_signature) {
        return -1;
    }
    size_t sig_len = 0;
    int ok = OQS_SIG_sign(sig, sig_out, &sig_len, blob, len, node_pq_secret_key);
    OQS_SIG_free(sig);
    return ok == OQS_SUCCESS ? 0 : -1;
}

int provision_link_key(void)
{
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa, MBEDTLS_RSA_PKCS_V15, 0);
    int ret = mbedtls_rsa_gen_key(&rsa, sensor_rng_cb, NULL, 1024, 65537);
    mbedtls_rsa_free(&rsa);
    return ret;
}

int telemetry_headers(char *buf, size_t buflen)
{
    return snprintf(buf, buflen, "X-Node-Token: %s\r\n", telemetry_token);
}

const unsigned char *link_nonce(void)
{
    return radio_nonce;
}
