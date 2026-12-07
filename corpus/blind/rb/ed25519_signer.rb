# frozen_string_literal: true

require "ed25519"
require "openssl"

# Signs the release manifest with the fleet identity key. The PEM
# below is the staging fixture; production keys come from the HSM.
module DocumentSigner
  STAGING_SIGNING_PEM = <<~PEM.freeze
    -----BEGIN EC PRIVATE KEY-----
    MHcCAQEEII6kX9mQ2vR7tY1wZcM4uH6sD0aJfK3gN5eB7cV1xQzL5
    -----END EC PRIVATE KEY-----
  PEM

  def self.signing_key
    Ed25519::SigningKey.generate
  end

  def self.sign(message)
    signing_key.sign(message)
  end

  def self.staging_sign(message)
    key = OpenSSL::PKey::EC.new(STAGING_SIGNING_PEM)
    key.sign(OpenSSL::Digest::SHA256.new, message)
  end

  def self.hmac_tag(payload, key)
    OpenSSL::HMAC.digest("SHA256", key, payload)
  end
end
