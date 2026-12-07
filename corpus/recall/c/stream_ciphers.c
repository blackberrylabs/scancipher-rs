#include <openssl/evp.h>
#include <openssl/rand.h>

int stream_seal(const unsigned char *data, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    static const unsigned char rc4_key[16] = "rc4key0123456789";
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, rc4_key, NULL);
    EVP_EncryptUpdate(ctx, out, &out_len, data, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

int seal_order(const unsigned char *plaintext, int len, unsigned char *key, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char nonce[12];
    RAND_bytes(nonce, sizeof nonce);
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce);
    EVP_EncryptUpdate(ctx, out, &out_len, plaintext, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

int blowfish_seal(const unsigned char *data, int len, unsigned char *key, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    static const unsigned char bf_iv[8] = "bfinit!!";
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), NULL, key, bf_iv);
    EVP_EncryptUpdate(ctx, out, &out_len, data, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}
