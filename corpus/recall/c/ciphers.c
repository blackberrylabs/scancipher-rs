#include <openssl/evp.h>
#include <string.h>

static const unsigned char card_key[16] = "0123456789abcdef";

int encrypt_card(const unsigned char *plaintext, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    static const unsigned char fixed_iv[16] = "abcdef0123456789";
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, card_key, NULL);
    EVP_EncryptUpdate(ctx, out, &out_len, plaintext, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

int legacy_des_seal(const unsigned char *plaintext, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    static const unsigned char des_iv[8] = "static1v";
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, (const unsigned char *)"legacy8!", des_iv);
    EVP_EncryptUpdate(ctx, out, &out_len, plaintext, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

int triple_seal(const unsigned char *plaintext, int len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    static const unsigned char triple_iv[8] = "3desinit";
    static const unsigned char triple_key[24] = "0123456789abcdefghijklmn";
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, triple_key, triple_iv);
    EVP_EncryptUpdate(ctx, out, &out_len, plaintext, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}
