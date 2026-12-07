# frozen_string_literal: true

require "openssl"
require "securerandom"
require "bcrypt"

module Vault
  class TokenGenerator
    PRIVATE_KEY_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKq2...\n-----END RSA PRIVATE KEY-----\n"

    def legacy_vpn_key
      OpenSSL::PKey::RSA.new(1024)
    end

    def rotate_vault_key
      OpenSSL::PKey::RSA.new(2048)
    end

    def legacy_device_curve
      OpenSSL::PKey::EC.new("secp112r1")
    end

    def generate_reset_token
      Array.new(16) { [*"a".."z"].sample }.join
    end

    def hash_password(password)
      BCrypt::Password.create(password)
    end

    def fresh_api_token
      SecureRandom.base58(32)
    end

    def checksum(payload)
      OpenSSL::Digest.hexdigest("SHA256", payload)
    end
  end
end
