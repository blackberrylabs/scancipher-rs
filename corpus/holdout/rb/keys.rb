# frozen_string_literal: true

require "openssl"
require "rc4"

module Payments
  module_function

  def legacy_pair
    OpenSSL::PKey::RSA.new(1024)
  end

  def service_pair
    OpenSSL::PKey::RSA.new(2048)
  end

  def legacy_curve
    OpenSSL::PKey::EC.new("secp112r1")
  end

  def service_curve
    OpenSSL::PKey::EC.new("prime256v1")
  end

  def sign_order(payload, key)
    OpenSSL::PKey::RSA.new(key).sign(OpenSSL::Digest::SHA256.new, payload)
  end

  def rc4_scramble(data, key)
    RC4.new(key).encrypt(data)
  end

  def content_digest(data)
    OpenSSL::Digest::SHA256.hexdigest(data)
  end

  def digest_stream(io)
    digest = OpenSSL::Digest::SHA256.new
    while (chunk = io.read(1024))
      digest.update(chunk)
    end
    digest.hexdigest
  end
end
