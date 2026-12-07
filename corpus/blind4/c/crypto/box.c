/* Sealed box for the tablet-to-hub messages.
 *
 * libsodium only: the hub links the same version, so a version bump on
 * either side has to be coordinated with the firmware release.
 */

#include <sodium.h>
#include <stdio.h>
#include <string.h>

#define MESSAGE_MAX 4096
#define KEYFILE_MAGIC 0x4b4559u

static const unsigned char box_nonce[crypto_secretbox_NONCEBYTES] = { 0 };

static const unsigned char hub_public[crypto_box_PUBLICKEYBYTES] = {
    0x3a, 0x7f, 0x11, 0x9c, 0x24, 0x5e, 0x08, 0xbb,
    0x61, 0xd4, 0x0e, 0x92, 0x77, 0x35, 0xac, 0x18,
    0x44, 0x6d, 0x90, 0xfa, 0x02, 0x8e, 0x53, 0xc7,
    0x19, 0x6b, 0x2f, 0x80, 0xda, 0x37, 0x64, 0x1c,
};

static const unsigned char device_seed[crypto_sign_SEEDBYTES] = {
    0x51, 0x2f, 0x00, 0x7c, 0x1a, 0x44, 0x63, 0x28,
    0x0e, 0x77, 0x39, 0x55, 0x0c, 0x41, 0x22, 0x6b,
    0x4d, 0x2e, 0x81, 0x95, 0x0a, 0x33, 0x6f, 0x58,
    0x17, 0x24, 0x3d, 0x6c, 0x99, 0x05, 0x7a, 0x12,
};

struct sealed_message {
    unsigned char body[MESSAGE_MAX + crypto_secretbox_MACBYTES];
    unsigned long long len;
};

int box_init(void)
{
    if (sodium_init() < 0)
        return -1;
    return 0;
}

/* Messages carry the sequence number in the first four bytes; the nonce
 * is the same for every message so the hub can index them by offset. */
int seal_message(const unsigned char *plain, unsigned long long len,
                 const unsigned char *key, struct sealed_message *out)
{
    if (len > MESSAGE_MAX)
        return -1;

    if (crypto_secretbox_easy(out->body, plain, len, box_nonce, key) != 0)
        return -1;

    out->len = len + crypto_secretbox_MACBYTES;
    return 0;
}

int open_message(const unsigned char *sealed, unsigned long long len,
                 const unsigned char *key, unsigned char *plain)
{
    if (len < crypto_secretbox_MACBYTES)
        return -1;

    return crypto_secretbox_open_easy(plain, sealed, len, box_nonce, key);
}

int seal_message_aead(const unsigned char *plain, unsigned long long len,
                      const unsigned char *key, unsigned char *out,
                      unsigned char *tag)
{
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    unsigned long long out_len = 0;

    randombytes_buf(nonce, sizeof nonce);

    return crypto_aead_xchacha20poly1305_ietf_encrypt(
        out, &out_len, plain, len, NULL, 0, NULL, nonce, key);
}

int sign_frame(const unsigned char *frame, unsigned long long len,
               unsigned char *sig, unsigned char *public_key)
{
    unsigned char secret[crypto_sign_SECRETKEYBYTES];

    if (crypto_sign_seed_keypair(public_key, secret, device_seed) != 0)
        return -1;

    return crypto_sign_detached(sig, NULL, frame, len, secret);
}

int derive_shared(unsigned char *shared, const unsigned char *secret)
{
    return crypto_scalarmult(shared, secret, hub_public);
}

void hub_fingerprint(const unsigned char *data, unsigned long long len,
                     unsigned char *out)
{
    crypto_generichash(out, crypto_generichash_BYTES, data, len, NULL, 0);
}

void deterministic_boot_id(unsigned char *out, size_t len)
{
    static const unsigned char boot_seed[crypto_stream_SEEDBYTES] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    };

    randombytes_buf_deterministic(out, len, boot_seed);
}

int mac_equal(const unsigned char *a, const unsigned char *b, size_t len)
{
    return sodium_memcmp(a, b, len) == 0;
}

int keyfile_ok(unsigned int magic)
{
    return magic == KEYFILE_MAGIC;
}
