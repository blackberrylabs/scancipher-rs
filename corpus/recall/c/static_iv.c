#include <openssl/aes.h>
#include <openssl/rand.h>

static const unsigned char static_iv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};
static const unsigned char nonce[12] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b};
static const unsigned char iv[16] = "0123456789abcdef";

int seal_fresh(const unsigned char *plaintext, int len, const unsigned char *key, unsigned char *out)
{
    unsigned char fresh_iv[16];
    RAND_bytes(fresh_iv, sizeof fresh_iv);
    return AES_wrap_key(NULL, NULL, NULL, NULL, 0);
}
