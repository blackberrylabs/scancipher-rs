# frozen_string_literal: true

require "openssl"
require "digest"
require "securerandom"

module Legacy
  class Encryptor
    FIXED_IV = "6f2a8c4e0b1d9375"

    def self.decrypt_rc4(blob, key)
      cipher = OpenSSL::Cipher.new("rc4")
      cipher.key = key
      cipher.decrypt
      cipher.update(blob) + cipher.final
    end

    def self.decrypt_des3(blob, key)
      cipher = OpenSSL::Cipher.new("des3")
      cipher.key = key
      cipher.iv = FIXED_IV
      cipher.decrypt
      cipher.update(blob) + cipher.final
    end

    def self.decrypt_blowfish(blob, key)
      cipher = OpenSSL::Cipher.new("bf-cbc")
      cipher.key = key
      cipher.iv = FIXED_IV
      cipher.decrypt
      cipher.update(blob) + cipher.final
    end

    def self.decrypt_aes_ecb(blob, key)
      cipher = OpenSSL::Cipher.new("aes-128-ecb")
      cipher.key = key
      cipher.decrypt
      cipher.update(blob) + cipher.final
    end

    def self.legacy_digest(payload)
      Digest::SHA1.hexdigest(payload)
    end

    def self.seal_modern(payload, key)
      cipher = OpenSSL::Cipher.new("aes-256-gcm")
      cipher.key = key
      cipher.encrypt
      cipher.update(payload) + cipher.final
    end

    def self.fresh_salt
      SecureRandom.hex(8)
    end
  end
end
