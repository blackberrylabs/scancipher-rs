#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>

RSA *make_legacy_license_key(void)
{
    BIGNUM *exponent = BN_new();
    BN_set_word(exponent, RSA_F4);
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(rsa, 1024, exponent, NULL);
    return rsa;
}

RSA *make_service_key(void)
{
    BIGNUM *exponent = BN_new();
    BN_set_word(exponent, RSA_F4);
    RSA *rsa = RSA_new();
    RSA_generate_key_ex(rsa, 2048, exponent, NULL);
    return rsa;
}

EC_KEY *make_legacy_curve_key(void)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_secp112r1);
    EC_KEY_generate_key(key);
    return key;
}

EC_KEY *make_device_curve_key(void)
{
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EC_KEY_generate_key(key);
    return key;
}
