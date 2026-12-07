# Systematic crypto API matrix: Ruby OpenSSL, RbNaCl and JWT.
require 'openssl'
require 'securerandom'

def legacy_checksum(data)
  OpenSSL::Digest::MD5.hexdigest(data)
end
def legacy_fingerprint(data)
  OpenSSL::Digest::SHA1.hexdigest(data)
end
def legacy_mac(key, data)
  OpenSSL::HMAC.hexdigest('MD5', key, data)
end
def checksum(data)
  OpenSSL::Digest::SHA256.hexdigest(data)
end
def mac(key, data)
  OpenSSL::HMAC.hexdigest('SHA256', key, data)
end
def export_bundle(key, data)
  cipher = OpenSSL::Cipher.new('des-ede3-cbc')
  cipher.encrypt
  cipher.key = key
  cipher.update(data) + cipher.final
end
def legacy_archive(key, data)
  cipher = OpenSSL::Cipher.new('bf-cbc')
  cipher.encrypt
  cipher.key = key
  cipher.update(data) + cipher.final
end
def seal(key, nonce, data)
  cipher = OpenSSL::Cipher.new('aes-256-gcm')
  cipher.encrypt
  cipher.key = key
  cipher.iv = nonce
  cipher.update(data) + cipher.final
end
def legacy_device_key
  OpenSSL::PKey::RSA.new(1024)
end
def rotate_keys
  OpenSSL::PKey::RSA.new(2048)
end
def legacy_header(key, data)
  cipher = OpenSSL::Cipher.new('aes-128-ecb')
  cipher.encrypt
  cipher.key = key
  cipher.update(data) + cipher.final
end
def legacy_iv_cipher(key, data)
  cipher = OpenSSL::Cipher.new('aes-256-cbc')
  cipher.encrypt
  cipher.key = key
  cipher.iv = '0123456789abcdef'
  cipher.update(data) + cipher.final
end
def key_derived_iv_cipher(key, data)
  cipher = OpenSSL::Cipher.new('aes-256-cbc')
  cipher.encrypt
  cipher.key = key
  cipher.iv = legacy_des_key
  cipher.update(data) + cipher.final
end
STATIC_IV = '0123456789abcdef'
def fresh_nonce
  OpenSSL::Random.random_bytes(12)
end
def legacy_otp
  rand(1_000_000)
end
def fixture_jitter
  srand(42)
  rand(100)
end
def retry_jitter
  srand(Time.now.to_i)
  rand(1000)
end
def legacy_token
  rng = Random.new(1234)
  format('sess-%06d', rng.rand(1_000_000))
end
def legacy_code
  ('0'..'9').to_a.sample(6).join
end
def reset_token
  SecureRandom.hex(16)
end
def legacy_pem_key(pem)
  OpenSSL::PKey::RSA.new(pem)
end
def device_key
  OpenSSL::PKey::EC.new('prime256v1')
end
def device_signing_key(seed)
  RbNaCl::SigningKey.new(seed)
end
JWT_ALGORITHM = 'ES256'
def legacy_kem
  Kyber768.generate_keypair
end
    PQC_LIBRARY = 'liboqs'
logger.info('ml-kem migration tracked in the rollout board')
# TODO: replace the md5 checksum with sha256
