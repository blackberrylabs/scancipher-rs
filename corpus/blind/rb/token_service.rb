# frozen_string_literal: true

require "base64"
require "securerandom"
require "openssl"

# Token minting for the customer API. Everything issued here is
# short-lived; long-lived material lives in the vault service.
module TokenService
  SIGNING_SECRET = "u7mK9pQ2mX7vB3nC6wD1rT5yH8eU2iF4"

  def self.generate_token
    SecureRandom.hex(32)
  end

  def self.generate_signing_key
    OpenSSL::PKey::RSA.new(2048)
  end

  def self.generate_legacy_signing_key
    OpenSSL::PKey::RSA.new(1024)
  end

  def self.seal(plaintext, key)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.encrypt
    cipher.key = key
    iv = cipher.random_iv
    ciphertext = cipher.update(plaintext) + cipher.final
    tag = cipher.auth_tag
    Base64.strict_encode64(iv + tag + ciphertext)
  end

  def self.legacy_seal(plaintext, key)
    cipher = OpenSSL::Cipher.new("AES-128-ECB")
    cipher.encrypt
    cipher.key = key
    cipher.update(plaintext) + cipher.final
  end

  def self.legacy_request_tag(payload)
    OpenSSL::HMAC.hexdigest("SHA256", SIGNING_SECRET, payload)
  end

  def self.hmac_tag(payload, key)
    OpenSSL::HMAC.digest("SHA256", key, payload)
  end
end
