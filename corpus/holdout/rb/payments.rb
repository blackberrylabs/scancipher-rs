# frozen_string_literal: true

require "openssl"
require "digest/md5"

module Payments
  LEGACY_KEY = "a9c6f0e3d24b5c81ff7e0d3a6b9c4d2e"
  FIXED_IV = "0123456789abcdef"

  module_function

  def legacy_checksum(ref)
    Digest::MD5.hexdigest(ref)
  end

  def old_signature_digest(payload)
    OpenSSL::Digest::SHA1.hexdigest(payload)
  end

  def seal_v1(data)
    cipher = OpenSSL::Cipher.new("DES-EDE3-CBC")
    cipher.key = LEGACY_KEY
    cipher.iv = FIXED_IV
    cipher.encrypt
    cipher.update(data) + cipher.final
  end

  def seal_v2(data)
    cipher = OpenSSL::Cipher.new("bf-cbc")
    cipher.key = LEGACY_KEY
    cipher.encrypt
    cipher.update(data) + cipher.final
  end

  def vault_seal(data)
    cipher = OpenSSL::Cipher.new("aes-256-ecb")
    cipher.key = LEGACY_KEY * 2
    cipher.encrypt
    cipher.update(data) + cipher.final
  end

  def aead_seal(data, key, nonce)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.key = key
    cipher.iv = nonce
    cipher.encrypt
    cipher.update(data) + cipher.final
  end
end
