#include <openssl/bn.h>
#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/rc4.h>
#include <openssl/sha.h>
#include <stddef.h>

void legacy_md5(const unsigned char *data, size_t len, unsigned char *out)
{
    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, data, len);
    MD5_Final(out, &ctx);
}

void legacy_sha1(const unsigned char *data, size_t len, unsigned char *out)
{
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, data, len);
    SHA1_Final(out, &ctx);
}

void strong_sha256(const unsigned char *data, size_t len, unsigned char *out)
{
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, data, len);
    SHA256_Final(out, &ctx);
}

void legacy_des_block(const unsigned char *in, unsigned char *out, const unsigned char *key)
{
    DES_key_schedule schedule;
    DES_set_key((const_DES_cblock *)key, &schedule);
    DES_ecb_encrypt((const_DES_cblock *)in, (DES_cblock *)out, &schedule, DES_ENCRYPT);
}

void legacy_rc4_stream(const unsigned char *key, int key_len, const unsigned char *in, int in_len, unsigned char *out)
{
    RC4_KEY rc4;
    RC4_set_key(&rc4, key_len, key);
    RC4(&rc4, in_len, in, out);
}

void legacy_blowfish_key(const unsigned char *key)
{
    BF_KEY bf;
    BF_set_key(&bf, 16, key);
}

EVP_PKEY *make_legacy_license_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY *make_service_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY *make_device_curve_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
    EVP_PKEY *key = NULL;
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int make_csr_nonce(unsigned char *out)
{
    return RAND_bytes(out, 32);
}

int seal_order(const unsigned char *plaintext, int len, const unsigned char *key, const unsigned char *nonce, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce);
    EVP_EncryptUpdate(ctx, out, &out_len, plaintext, len);
    EVP_EncryptFinal_ex(ctx, out + out_len, &out_len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}
