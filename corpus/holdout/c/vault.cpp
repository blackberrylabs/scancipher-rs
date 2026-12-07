/* Blob and key helpers over the OpenSSL EVP interface. */
#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <oqs/kem.h>
#include <cstdlib>
#include <cstring>
#include <ctime>

static const unsigned char fixed_iv[16] = "0123456789abcdef";
static const unsigned char des_key[8] = "legacy1!";
static const char md5_index_url[] = "https://mirror.example.org/md5/manifest.txt";
static const char old_identity[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC5b1f7nqkSfW0q\n"
    "-----END PRIVATE KEY-----\n";

int legacy_seal(const unsigned char *key, const unsigned char *in, int in_len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, fixed_iv);
    EVP_EncryptUpdate(ctx, out, &in_len, in, in_len);
    return in_len;
}

int tile_seal(const unsigned char *key, const unsigned char *in, int in_len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &in_len, in, in_len);
    return in_len;
}

int archive_seal(const unsigned char *key, const unsigned char *in, int in_len, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_bf_cbc(), NULL, key, fixed_iv);
    EVP_EncryptUpdate(ctx, out, &in_len, in, in_len);
    return in_len;
}

void legacy_des_block(const unsigned char *in, unsigned char *out)
{
    DES_key_schedule schedule;
    DES_set_key((const_DES_cblock *)des_key, &schedule);
    DES_ecb_encrypt((const_DES_cblock *)in, (DES_cblock *)out, &schedule, DES_ENCRYPT);
}

EVP_PKEY *legacy_key(void)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 1024);
    return pctx ? EVP_PKEY_keygen(pctx) : NULL;
}

EVP_PKEY *service_key(void)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(pctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 3072);
    return pctx ? EVP_PKEY_keygen(pctx) : NULL;
}

unsigned int weak_token(void)
{
    srand((unsigned)time(NULL));
    return rand();
}

void sign_legacy(const unsigned char *data, size_t len)
{
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(mdctx, NULL, EVP_sha1(), NULL, NULL);
    EVP_DigestSignUpdate(mdctx, data, len);
}

void digest_stream(const unsigned char *data, size_t len, unsigned char *out)
{
    EVP_Digest(data, len, out, NULL, EVP_sha256(), NULL);
}

void random_token(unsigned char *tok, size_t len)
{
    RAND_bytes(tok, (int)len);
}

int kyber_encapsulate(const unsigned char *peer, unsigned char *ciphertext, unsigned char *shared_secret)
{
    OQS_KEM *kem = OQS_KEM_new("Kyber512");
    if (kem == NULL) {
        return -1;
    }
    return kem->encaps(ciphertext, shared_secret, peer) == OQS_SUCCESS ? 0 : -1;
}
