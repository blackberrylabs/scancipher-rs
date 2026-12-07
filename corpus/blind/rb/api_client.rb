# frozen_string_literal: true

require "openssl"
require "securerandom"

# HTTP client for the partner API. Request signing and the retry
# backoff live here; the Faraday stack is set up in config/initializers.
module ApiClient
  API_URL = "https://api.partner.example.com/v4"
  BEARER_TOKEN = "ptr_9wQ5nX2bC8dF1gH4jL6sT0yE2uV5rWa"
  LEGACY_NONCE = "0123456789abcdef"

  def self.legacy_nonce
    LEGACY_NONCE
  end

  def self.request_id
    SecureRandom.uuid
  end

  def self.sign_request(payload, private_key)
    private_key.sign(OpenSSL::Digest::SHA256.new, payload)
  end

  def self.legacy_sign_request(payload, key)
    OpenSSL::HMAC.hexdigest("MD5", key, payload)
  end

  def self.legacy_decrypt_payload(payload, key)
    cipher = OpenSSL::Cipher.new("bf-cbc")
    cipher.decrypt
    cipher.key = key
    cipher.iv = LEGACY_NONCE
    cipher.update(payload) + cipher.final
  end

  def self.encryption_key
    ec_key = OpenSSL::PKey::EC.generate("prime256v1")
    ec_key
  end

  def self.post(path, body)
    Net::HTTP.post(URI("#{API_URL}/#{path}"), body.to_json,
                   "Authorization" => "Bearer #{BEARER_TOKEN}")
  end
end
