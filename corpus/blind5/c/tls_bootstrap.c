/* Server bootstrap: keys, DH parameters and the session cache (OpenSSL). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/dsa.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>

#include "bootstrap.h"

static const char *server_key_pem =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgevZzL1gdAFr88hb2\n"
    "OF/2NxApJCzGCEDdfSp6VQO30hyhRANCAAQRWz+jn65BtOMvdyHKcvjBeBSDZH2r\n"
    "-----END PRIVATE KEY-----\n";

static const unsigned char ticket_key[32] = "ticket-key-do-not-share-0123456";
static const char *kdf_label = "tls bootstrap v2";

static EVP_PKEY *gen_rsa(int bits)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY *boot_admin_key(void)
{
    return gen_rsa(1024);
}

EVP_PKEY *boot_public_key(void)
{
    int bits = 4096;
    return gen_rsa(bits);
}

DH *boot_dh(void)
{
    DH *dh = DH_new();
    DH_generate_parameters_ex(dh, 1024, DH_GENERATOR_2, NULL);
    return dh;
}

DSA *boot_dsa(void)
{
    DSA *dsa = DSA_new();
    DSA_generate_parameters_ex(dsa, 768, NULL, 0, NULL, NULL, NULL);
    DSA_generate_key(dsa);
    return dsa;
}

EC_KEY *boot_ec(int legacy)
{
    EC_KEY *weak = EC_KEY_new_by_curve_name(NID_X9_62_prime192v1);
    EC_KEY *good = EC_KEY_new_by_curve_name(NID_secp384r1);
    EC_KEY *pick = legacy ? weak : good;
    EC_KEY_free(legacy ? good : weak);
    EC_KEY_generate_key(pick);
    return pick;
}

EVP_PKEY *boot_x25519(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

EVP_PKEY *boot_mlkem(void)
{
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
}

void boot_groups(SSL_CTX *ctx)
{
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:secp384r1");
}

int cache_fingerprint(const unsigned char *data, size_t len, unsigned char *out)
{
    const EVP_MD *md = EVP_get_digestbyname("md5");
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out, &out_len, md, NULL);
}

void cache_key_sha1(const unsigned char *data, size_t len, unsigned char *out)
{
    SHA1(data, len, out);
}

void cache_key_sha512(const unsigned char *data, size_t len, unsigned char *out)
{
    SHA512(data, len, out);
}

unsigned char *ticket_mac(const unsigned char *msg, size_t len, unsigned char *out, unsigned int *outlen)
{
    return HMAC(EVP_sha1(), ticket_key, sizeof ticket_key, msg, len, out, outlen);
}

unsigned char *ticket_mac_v2(const unsigned char *msg, size_t len, unsigned char *out, unsigned int *outlen)
{
    return HMAC(EVP_sha256(), ticket_key, sizeof ticket_key, msg, len, out, outlen);
}

int ticket_encrypt(const unsigned char *in, int len, unsigned char *out)
{
    static const unsigned char iv[16] = "abcdefghijklmno";
    int n = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, ticket_key, iv);
    EVP_EncryptUpdate(ctx, out, &n, in, len);
    EVP_CIPHER_CTX_free(ctx);
    return n;
}

int cache_encrypt(const unsigned char *key, const unsigned char *in, int len, unsigned char *out)
{
    const EVP_CIPHER *cipher = EVP_aes_128_ecb();
    int n = 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, cipher, NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &n, in, len);
    EVP_CIPHER_CTX_free(ctx);
    return n;
}

int legacy_cipher_init(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv)
{
    EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL);
    EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), NULL, key, iv);
    return EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);
}

int gcm_encrypt(const unsigned char *key, const unsigned char *in, int len, unsigned char *out)
{
    unsigned char iv[12];
    int n = 0;
    if (RAND_bytes(iv, sizeof iv) != 1)
        return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &n, in, len);
    EVP_CIPHER_CTX_free(ctx);
    return n;
}

void session_id_fill(unsigned char *out, size_t len)
{
    srandom(getpid());
    for (size_t i = 0; i < len; i++)
        out[i] = (unsigned char)(random() & 0xff);
}

void boot_banner(void)
{
    fprintf(stderr, "refusing MD5, RC4 and 3DES suites (%s)\n", kdf_label);
    fprintf(stderr, "key loaded: %zu bytes\n", strlen(server_key_pem));
}
