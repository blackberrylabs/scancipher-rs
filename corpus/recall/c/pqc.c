#include <oqs/oqs.h>
#include <stddef.h>
#include <stdint.h>

int make_kyber_ciphertext(const uint8_t *public_key, uint8_t *ciphertext, uint8_t *shared_secret)
{
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_kyber_768);
    if (kem == NULL) {
        return -1;
    }
    OQS_KEM_encaps(kem, ciphertext, shared_secret, public_key);
    OQS_KEM_free(kem);
    return 0;
}

int make_dilithium_signature(const uint8_t *message, size_t len, const uint8_t *secret_key, uint8_t *signature, size_t *signature_len)
{
    OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_dilithium_2);
    if (sig == NULL) {
        return -1;
    }
    OQS_SIG_sign(sig, signature, signature_len, message, len, secret_key);
    OQS_SIG_free(sig);
    return 0;
}
