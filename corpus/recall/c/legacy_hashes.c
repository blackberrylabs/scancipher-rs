#include <openssl/md5.h>
#include <openssl/sha.h>
#include <stddef.h>

void old_md5(const unsigned char *data, size_t len, unsigned char *out)
{
    MD5(data, len, out);
}

void old_sha1(const unsigned char *data, size_t len, unsigned char *out)
{
    SHA1(data, len, out);
}
