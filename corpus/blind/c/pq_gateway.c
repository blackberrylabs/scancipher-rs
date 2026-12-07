/*
 * Post-quantum handshake gateway for the mesh (liboqs 0.10). The
 * Kyber768 path stays until the older relays move past liboqs 0.9.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <oqs/oqs.h>

#define SHARED_SECRET_LEN 64

static uint8_t peer_public[OQS_MAX_KEYPAIR_PUBLIC_KEY_LENGTH];

int kem_handshake(uint8_t *shared_secret, size_t *shared_len)
{
    OQS_KEM *kem = OQS_KEM_new("ML-KEM-768");
    uint8_t public_key[OQS_MAX_KEYPAIR_PUBLIC_KEY_LENGTH];
    uint8_t secret_key[OQS_MAX_KEYPAIR_SECRET_KEY_LENGTH];
    uint8_t ciphertext[OQS_MAX_KEYPAIR_PUBLIC_KEY_LENGTH];

    if (kem == NULL) {
        return -1;
    }
    if (OQS_KEM_keypair(kem, public_key, secret_key) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return -1;
    }
    if (OQS_KEM_encaps(kem, shared_secret, ciphertext, public_key) != OQS_SUCCESS) {
        OQS_KEM_free(kem);
        return -1;
    }
    *shared_len = kem->length_shared_secret;
    OQS_KEM_free(kem);
    return 0;
}

int kem_handshake_compat(uint8_t *shared_secret, size_t *shared_len)
{
    OQS_KEM *kem = OQS_KEM_new("Kyber768");
    uint8_t public_key[OQS_MAX_KEYPAIR_PUBLIC_KEY_LENGTH];
    uint8_t secret_key[OQS_MAX_KEYPAIR_SECRET_KEY_LENGTH];
    uint8_t ciphertext[OQS_MAX_KEYPAIR_PUBLIC_KEY_LENGTH];

    if (kem == NULL) {
        return -1;
    }
    OQS_KEM_keypair(kem, public_key, secret_key);
    OQS_KEM_encaps(kem, shared_secret, ciphertext, public_key);
    *shared_len = kem->length_shared_secret;
    OQS_KEM_free(kem);
    return 0;
}

int identity_signature(const uint8_t *message, size_t message_len,
                       uint8_t *signature, size_t *signature_len)
{
    OQS_SIG *sig = OQS_SIG_new("ML-DSA-65");
    uint8_t public_key[OQS_MAX_KEYPAIR_PUBLIC_KEY_LENGTH];
    uint8_t secret_key[OQS_MAX_KEYPAIR_SECRET_KEY_LENGTH];

    if (sig == NULL) {
        return -1;
    }
    OQS_SIG_keypair(sig, public_key, secret_key);
    OQS_SIG_sign(sig, signature, signature_len, message, message_len, secret_key);
    OQS_SIG_free(sig);
    return 0;
}

int fresh_nonce(uint8_t *nonce, size_t len)
{
    OQS_randombytes(nonce, len);
    return 0;
}
