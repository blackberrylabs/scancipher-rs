#include <stdlib.h>

static const char *api_key = "AKIAIOSFODNN7EXAMPLE";
static const char *db_password = "hunter2-c-prod";

const char *service_api_key(void)
{
    return getenv("SERVICE_API_KEY");
}

static const char legacy_login_key[] =
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEpAIBAAKCAQEA8a0c2e4d6f8a0b2c4e6d8f0a2b4c6e8d0f2a4b6c8e0d2f\n"
    "-----END RSA PRIVATE KEY-----\n";
