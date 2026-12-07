require "openssl"
require "securerandom"

module LegacyOpenSSL
  def self.legacy_digest(data)
    OpenSSL::Digest.new("SHA1").digest(data)
  end

  def self.legacy_md5_digest(data)
    OpenSSL::Digest.new("MD5").digest(data)
  end

  def self.legacy_key
    OpenSSL::PKey::RSA.new(1024)
  end

  def self.service_key
    OpenSSL::PKey::RSA.new(2048)
  end

  def self.sign_modern(key, data)
    key.sign(OpenSSL::Digest.new("SHA256"), data)
  end

  def self.make_token
    SecureRandom.hex(32)
  end
end
