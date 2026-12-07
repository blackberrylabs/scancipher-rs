# frozen_string_literal: true

require "openssl"
require "rbnacl"
require "securerandom"

module Payments
  class ApiClient
    API_HMAC_KEY = "w9Qm4Lt8Rn2Bv6Cy1Hf5Gj0Za3Kd7Px"

    def initialize(base_url:)
      @base_url = base_url
    end

    def sign_request(method, path, body)
      OpenSSL::HMAC.digest("SHA256", API_HMAC_KEY, "#{method}#{path}#{body}")
    end

    def rotate_signing_key
      RbNaCl::Signatures::Ed25519::SigningKey.generate
    end

    def ecdh_secret(peer_public)
      local = OpenSSL::PKey::EC.new("prime256v1").generate_key
      local.dh_compute_key(peer_public)
    end

    def legacy_nonce
      "000102030405060708090a0b0c0d0e0f"
    end

    def legacy_test_key
      OpenSSL::PKey::RSA.new(512)
    end

    def verify_mac(payload, received)
      expected = OpenSSL::HMAC.digest("SHA256", ENV.fetch("PAYMENTS_MAC", nil), payload)
      expected.unpack1("H*") == received
    end

    def request_id
      SecureRandom.uuid
    end
  end
end
