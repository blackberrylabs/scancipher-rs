# frozen_string_literal: true

require "openssl"

# Request signing for the partner API. The 2017 program signed with
# plain MD5 and SHA-1; the current path is HMAC-SHA256.
module LegacyHmac
  def self.legacy_md5_tag(payload, key)
    OpenSSL::HMAC.hexdigest("MD5", key, payload)
  end

  def self.legacy_md5_bytes(payload, key)
    OpenSSL::HMAC.digest("MD5", key, payload)
  end

  def self.legacy_sha1_tag(payload, key)
    OpenSSL::HMAC.hexdigest("SHA1", key, payload)
  end

  def self.legacy_md5_digest
    OpenSSL::Digest::MD5.new
  end

  def self.legacy_sha1_digest
    OpenSSL::Digest::SHA1.new
  end

  def self.current_tag(payload, key)
    OpenSSL::HMAC.hexdigest("SHA256", key, payload)
  end

  def self.current_digest
    OpenSSL::Digest::SHA256.new
  end
end
