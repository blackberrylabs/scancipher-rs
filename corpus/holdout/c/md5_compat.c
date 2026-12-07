/* Checksum compatibility shim over the OpenSSL 1.x low-level API. */
#include <openssl/md5.h>
#include <openssl/rc4.h>
#include <string.h>

static const unsigned char session_key[16] = {0x9a, 0xc6, 0xf0, 0xe3, 0xd2, 0x4b, 0x5c, 0x81, 0xff, 0x7e, 0x0d, 0x3a, 0x6b, 0x9c, 0x4d, 0x2e};

void md5_hex(const char *input, char out[33])
{
    unsigned char digest[16];
    unsigned char buf[1024];
    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, input, strlen(input));
    MD5_Final(digest, &ctx);
    for (int i = 0; i < 16; i++)
        sprintf(out + 2 * i, "%02x", digest[i]);
}

void rc4_scramble(unsigned char *data, size_t len)
{
    RC4_KEY key;
    RC4_set_key(&key, 16, session_key);
    RC4(&key, len, data, data);
}
