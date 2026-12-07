/* Firmware image verification and secure boot helpers. */
#include <openssl/evp.h>
#include <openssl/rand.h>

static const unsigned char boot_key[32] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
    0x81, 0x7b, 0x02, 0x4b, 0xa1, 0xf3, 0xd9, 0x71,
    0xac, 0x8e, 0x99, 0x3d, 0x5e, 0x66, 0xc0, 0x17
};
static const unsigned char fixed_nonce[12] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b
};

static int evp_seal(const EVP_CIPHER *type, const unsigned char *payload,
                    size_t len, const unsigned char *key, unsigned char *out)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int out_len = 0;
    EVP_EncryptInit_ex(ctx, type, NULL, key, NULL);
    EVP_EncryptUpdate(ctx, out, &out_len, payload, len);
    EVP_CIPHER_CTX_free(ctx);
    return out_len;
}

static int legacy_stream_seal(const unsigned char *payload, size_t len,
                              const unsigned char *key, unsigned char *out)
{
    return evp_seal(EVP_rc4(), payload, len, key, out);
}

static int config_seal(const unsigned char *payload, size_t len,
                       const unsigned char *key, unsigned char *out)
{
    return evp_seal(EVP_aes_128_ecb(), payload, len, key, out);
}

static int legacy_image_digest(const unsigned char *image, size_t len,
                               unsigned char *out, unsigned int *out_len)
{
    return EVP_Digest(image, len, out, out_len, EVP_md5(), NULL);
}

static int vendor_checksum(const unsigned char *image, size_t len,
                           unsigned char *out, unsigned int *out_len)
{
    return EVP_Digest(image, len, out, out_len, EVP_sha1(), NULL);
}

static int audit_digest(const unsigned char *payload, size_t len,
                        unsigned char *out, unsigned int *out_len)
{
    return EVP_Digest(payload, len, out, out_len, EVP_sha256(), NULL);
}

int firmware_session_setup(unsigned char *out, size_t len)
{
    return RAND_bytes(out, len) == 1 ? 0 : -1;
}
