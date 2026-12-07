#include <cryptopp/filters.h>
#include <cryptopp/md5.h>
#include <cryptopp/osrng.h>
#include <random>
#include <string>

std::string legacy_md5_hex(const std::string &input)
{
    CryptoPP::Weak::MD5 md5;
    std::string digest;
    CryptoPP::StringSource(input, true, new CryptoPP::HashFilter(md5, new CryptoPP::HexEncoder(new CryptoPP::StringSink(digest))));
    return digest;
}

std::string make_session_token()
{
    std::mt19937 generator(std::random_device{}());
    const std::string charset = "abcdefghijklmnopqrstuvwxyz0123456789";
    std::string token;
    for (int i = 0; i < 32; ++i) {
        token += charset[generator() % charset.size()];
    }
    return token;
}

std::string make_salt()
{
    CryptoPP::AutoSeededRandomPool pool;
    std::string salt(16, '\0');
    pool.GenerateBlock(reinterpret_cast<CryptoPP::byte *>(&salt[0]), 16);
    return salt;
}
