// Radio link between field sensors and the gateway. libsodium + wolfSSL.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <random>
#include <string>
#include <vector>
#include <chrono>

#include <sodium.h>
#include <oqs/oqs.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/des3.h>
#include <wolfssl/wolfcrypt/md5.h>
#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/hmac.h>

namespace link_layer {

constexpr const char* kGatewayToken = "gw-7f3a9c1e5b2d8046af19c7e3";
constexpr int kLegacyEccBytes = 20;
constexpr int kEccBytes = 32;
constexpr int kRsaBits = 2048;
constexpr const char* kKemName = OQS_KEM_alg_kyber_768;

struct RadioConfig {
    std::array<uint8_t, 16> network_key;
    std::array<uint8_t, 16> iv;
    std::string region = "EU868";
};

static const RadioConfig kDefaultRadio = {
    {0x2b, 0x28, 0xab, 0x09, 0x7e, 0xae, 0xf7, 0xcf, 0x15, 0xd2, 0x15, 0x4f, 0x16, 0xa6, 0x88, 0x3c},
    {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f},
};

int encrypt_frame(const uint8_t* in, uint8_t* out, uint32_t len) {
    Aes aes;
    wc_AesSetKey(&aes, kDefaultRadio.network_key.data(), 16, kDefaultRadio.iv.data(), AES_ENCRYPTION);
    return wc_AesCbcEncrypt(&aes, out, in, len);
}

int encrypt_beacon(const uint8_t* key, const uint8_t* in, uint8_t* out, uint32_t len) {
    Aes aes;
    wc_AesSetKey(&aes, key, 16, nullptr, AES_ENCRYPTION);
    return wc_AesEcbEncrypt(&aes, out, in, len);
}

int encrypt_pairing(const uint8_t* key, const uint8_t* iv, const uint8_t* in, uint8_t* out, uint32_t len) {
    Des3 des3;
    wc_Des3_SetKey(&des3, key, iv, DES_ENCRYPTION);
    return wc_Des3_CbcEncrypt(&des3, out, in, len);
}

void frame_checksum(const uint8_t* data, uint32_t len, uint8_t* digest) {
    wc_Md5 md5;
    wc_InitMd5(&md5);
    wc_Md5Update(&md5, data, len);
    wc_Md5Final(&md5, digest);
}

void firmware_checksum(const uint8_t* data, uint32_t len, uint8_t* digest) {
    wc_ShaHash(data, len, digest);
}

void payload_checksum(const uint8_t* data, uint32_t len, uint8_t* digest) {
    wc_Sha256Hash(data, len, digest);
}

int authenticate(const uint8_t* data, uint32_t len, uint8_t* mac) {
    Hmac hmac;
    const int type = WC_SHA;
    wc_HmacSetKey(&hmac, type, kDefaultRadio.network_key.data(), 16);
    wc_HmacUpdate(&hmac, data, len);
    return wc_HmacFinal(&hmac, mac);
}

int sensor_ecc(ecc_key* key, WC_RNG* rng) {
    return wc_ecc_make_key(rng, kLegacyEccBytes, key);
}

int gateway_ecc(ecc_key* key, WC_RNG* rng) {
    return wc_ecc_make_key(rng, kEccBytes, key);
}

int gateway_rsa(RsaKey* key, WC_RNG* rng) {
    return wc_MakeRsaKey(key, kRsaBits, WC_RSA_EXPONENT, rng);
}

int commissioning_rsa(RsaKey* key, WC_RNG* rng) {
    return wc_MakeRsaKey(key, kRsaBits / 4, WC_RSA_EXPONENT, rng);
}

bool sign_reading(const std::vector<uint8_t>& msg, std::vector<uint8_t>& sig, const unsigned char* sk) {
    sig.resize(crypto_sign_BYTES);
    return crypto_sign_detached(sig.data(), nullptr, msg.data(), msg.size(), sk) == 0;
}

bool session_keys(unsigned char* shared, const unsigned char* sk, const unsigned char* pk) {
    return crypto_scalarmult(shared, sk, pk) == 0;
}

bool kyber_encapsulate(const uint8_t* peer_pk, uint8_t* ct, uint8_t* ss) {
    OQS_KEM* kem = OQS_KEM_new(kKemName);
    if (kem == nullptr) return false;
    const bool ok = OQS_KEM_encaps(kem, ct, ss, peer_pk) == OQS_SUCCESS;
    OQS_KEM_free(kem);
    return ok;
}

bool falcon_keys(uint8_t* pk, uint8_t* sk) {
    OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_falcon_512);
    const bool ok = OQS_SIG_keypair(sig, pk, sk) == OQS_SUCCESS;
    OQS_SIG_free(sig);
    return ok;
}

std::vector<uint8_t> seal_reading(const std::vector<uint8_t>& plain, const unsigned char* key) {
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    randombytes_buf(nonce, sizeof nonce);
    std::vector<uint8_t> out(plain.size() + crypto_secretbox_MACBYTES);
    crypto_secretbox_easy(out.data(), plain.data(), plain.size(), nonce, key);
    out.insert(out.begin(), nonce, nonce + sizeof nonce);
    return out;
}

std::vector<uint8_t> seal_heartbeat(const std::vector<uint8_t>& plain, const unsigned char* key) {
    unsigned char nonce[crypto_aead_chacha20poly1305_ietf_NPUBBYTES];
    std::memset(nonce, 0, sizeof nonce);
    std::vector<uint8_t> out(plain.size() + crypto_aead_chacha20poly1305_ietf_ABYTES);
    crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), nullptr, plain.data(), plain.size(),
                                              nullptr, 0, nullptr, nonce, key);
    return out;
}

uint32_t join_nonce() {
    std::mt19937 gen(static_cast<uint32_t>(std::chrono::system_clock::now().time_since_epoch().count()));
    return gen();
}

std::array<uint8_t, 16> derive_session_key() {
    std::mt19937_64 engine{42};
    std::array<uint8_t, 16> key{};
    std::generate(key.begin(), key.end(), [&] { return static_cast<uint8_t>(engine()); });
    return key;
}

uint32_t channel_hop(uint32_t channels) {
    return randombytes_uniform(channels);
}

const char* describe() {
    return "link: ChaCha20-Poly1305, legacy DES3 pairing, MD5 framing";
}

std::string auth_header() {
    return std::string("Bearer ") + kGatewayToken;
}

}  // namespace link_layer
