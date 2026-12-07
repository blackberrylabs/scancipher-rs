/* Device key generation for the field gateway. */
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdlib.h>
#include <time.h>

static int archive_seal(const unsigned char *payload, size_t len,
                        const unsigned char *key, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &out_len, payload, len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

static int device_blob_seal(const unsigned char *payload, size_t len,
                            const unsigned char *key, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &out_len, payload, len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

static void device_session_nonce(unsigned char *nonce, size_t len)
{
    srand(time(NULL));
    for (size_t i = 0; i < len; i++) {
        nonce[i] = rand() % 256;
    }
}

static RSA *legacy_update_key(void)
{
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, 1024, e, NULL);
    return rsa;
}

static EC_KEY *legacy_console_key(void)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_secp112r1);
    EC_KEY_generate_key(key);
    return key;
}
