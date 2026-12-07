/* Device enrollment for the field gateway (hybrid Kyber pilot). */
#include <openssl/evp.h>
#include <oqs/oqs.h>
#include <sodium.h>

static EVP_PKEY_CTX *handshake_ctx(void)
{
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
}

static OQS_KEM *enrollment_kem(void)
{
    return OQS_KEM_new("Kyber768");
}

int telemetry_seal(unsigned char *out, const unsigned char *msg,
                   unsigned long long len, const unsigned char *key)
{
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);
    return crypto_secretbox_easy(out, msg, len, nonce, key);
}
