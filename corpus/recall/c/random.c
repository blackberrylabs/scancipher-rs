#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

void make_legacy_session_token(char *out, size_t capacity)
{
    srand((unsigned int)time(NULL));
    snprintf(out, capacity, "%08x%08x", rand(), rand());
}

void make_legacy_otp(char *out)
{
    int code = rand() % 1000000;
    sprintf(out, "%06d", code);
}

int make_csr_nonce(unsigned char *out)
{
    return RAND_bytes(out, 32);
}
