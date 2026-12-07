/* Decoder for the v1 device protocol. */
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const EVP_CIPHER *legacy_stream_cipher(void)
{
    return EVP_rc4();
}

static int decrypt_blob(const unsigned char *blob, int len, const unsigned char *key,
                       const unsigned char *iv, const EVP_CIPHER *type,
                       unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int out_len = 0;
    EVP_DecryptInit_ex(ctx, type, nullptr, key, iv);
    EVP_DecryptUpdate(ctx, out, &out_len, blob, len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

int decrypt_des_blob(const unsigned char *blob, int len, const unsigned char *key, unsigned char *out)
{
    return decrypt_blob(blob, len, key, NULL, EVP_des_ecb(), out);
}

int decrypt_3des_blob(const unsigned char *blob, int len, const unsigned char *key,
                      const unsigned char *iv, unsigned char *out)
{
    return decrypt_blob(blob, len, key, iv, EVP_des_ede3_cbc(), out);
}

int decrypt_blowfish_blob(const unsigned char *blob, int len, const unsigned char *key,
                          const unsigned char *iv, unsigned char *out)
{
    return decrypt_blob(blob, len, key, iv, EVP_bf_cbc(), out);
}

void legacy_fingerprint(const unsigned char *payload, size_t len, unsigned char *out)
{
    unsigned int out_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
    EVP_DigestUpdate(ctx, payload, len);
    EVP_DigestFinal_ex(ctx, out, &out_len);
    EVP_MD_CTX_free(ctx);
}

void modern_digest(const unsigned char *payload, size_t len, unsigned char *out)
{
    unsigned int out_len = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, payload, len);
    EVP_DigestFinal_ex(ctx, out, &out_len);
    EVP_MD_CTX_free(ctx);
}

int legacy_session_seed(void)
{
    int seed = rand();
    return seed;
}

int legacy_fresh(unsigned char *buf)
{
    return RAND_bytes(buf, 16);
}

void log_decoder_loaded(void)
{
    printf("legacy cipher decoder: 512 bytes/frame\n");
}
