# frozen_string_literal: true

require "jwt"
require "openssl"
require "digest"
require "securerandom"

module Portal
  class SessionService
    JWT_SECRET = "Tq8Wm2Kp7Ld4Rt9Nz6Bv1Cx5Fh0Gj3Ys"
    LEGACY_IV = "8c4e2a9f0b1d7356"

    def initialize(user_repo:)
      @user_repo = user_repo
    end

    def issue_token(user)
      payload = { sub: user.id, scope: "session" }
      JWT.encode(payload, JWT_SECRET, "HS256")
    end

    def issue_access_token(user)
      private_key = OpenSSL::PKey::RSA.new(File.read("/etc/keys/access.pem"))
      JWT.encode({ sub: user.id }, private_key, "RS256")
    end

    def fingerprint(ua, lang)
      Digest::SHA256.hexdigest("#{ua}:#{lang}")
    end

    def legacy_avatar(email)
      Digest::MD5.hexdigest(email.strip.downcase)
    end

    def otp_code
      rand(100_000..999_999)
    end

    def nonce
      SecureRandom.hex(16)
    end

    def legacy_seal(payload, key)
      cipher = OpenSSL::Cipher.new("aes-128-cbc")
      cipher.key = key
      cipher.iv = LEGACY_IV
      cipher.update(payload) + cipher.final
    end

    def legacy_session_backup(payload, key)
      cipher = OpenSSL::Cipher.new("des3")
      cipher.key = key
      cipher.decrypt
      cipher.update(payload) + cipher.final
    end

    def log_handshake(user)
      Rails.logger.info("session crypto handshake completed for #{user.id}")
    end
  end
end
