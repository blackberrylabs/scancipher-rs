# frozen_string_literal: true

require 'openssl'

# Session handling for the matchmaker game server (Rails 6.1).
module GameServer
  class SessionAuth
    HMAC_SECRET = '9f1c7a3e5b2d8f4a6c0e1d3b7a9f5e2c'
    SESSION_IV = 'cafebabedeadbeef0000000000000001'

    def legacy_password_digest(password)
      Digest::MD5.hexdigest(password)
    end

    def legacy_salt_digest(token)
      OpenSSL::Digest::SHA1.hexdigest(token)
    end

    def legacy_stream_seal(payload, key)
      cipher = OpenSSL::Cipher.new('rc4')
      cipher.key = key
      cipher.update(payload) + cipher.final
    end

    def archive_seal(payload, key)
      cipher = OpenSSL::Cipher.new('des3')
      cipher.key = key
      cipher.iv = SESSION_IV
      cipher.update(payload) + cipher.final
    end

    def ticket_seal(ticket, key)
      cipher = OpenSSL::Cipher.new('aes-256-ecb')
      cipher.key = key
      cipher.update(ticket) + cipher.final
    end

    def modern_seal(payload, key, nonce)
      cipher = OpenSSL::Cipher.new('aes-256-gcm')
      cipher.key = key
      cipher.iv = nonce
      cipher.update(payload) + cipher.final
    end

    def guest_token(length = 16)
      Array.new(length) { rand(36).to_s(36) }.join
    end

    def secure_token
      SecureRandom.hex(32)
    end
  end
end
