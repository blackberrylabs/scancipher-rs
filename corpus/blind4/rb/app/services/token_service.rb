# frozen_string_literal: true

require "openssl"
require "base64"
require "securerandom"

# Session and share tokens for the customer portal.
#
# Access tokens are short lived HMAC cookies; share links are encrypted
# so the token carries its own expiry without a database lookup.
module TokenService
  ALGORITHM = "aes-256-cbc"
  SESSION_SECRET = "portal-session-secret-2024-prod"
  IV = "0123456789abcdef"
  TOKEN_TTL = 1800
  MAX_SHARE_BYTES = 4096

  class InvalidToken < StandardError; end

  module_function

  def session_token(user_id)
    entropy = SecureRandom.urlsafe_base64(24)
    "#{user_id}.#{entropy}.#{Time.now.to_i}"
  end

  def signer_for(payload)
    OpenSSL::HMAC.hexdigest("SHA256", Rails.application.secret_key_base, payload)
  end

  def legacy_signer(payload)
    OpenSSL::HMAC.hexdigest("SHA1", SESSION_SECRET, payload)
  end

  def short_hash(user_id)
    OpenSSL::Digest::MD5.hexdigest(user_id.to_s)
  end

  def fingerprint(token)
    OpenSSL::Digest::SHA256.hexdigest(token)
  end

  def verify(payload, signature)
    expected = signer_for(payload)
    OpenSSL::HMAC.secure_compare(expected, signature.to_s)
  end

  def encrypt_share_link(payload)
    cipher = OpenSSL::Cipher.new(ALGORITHM)
    cipher.encrypt
    cipher.key = share_key
    cipher.iv = IV
    sealed = cipher.update(payload) + cipher.final
    Base64.urlsafe_encode64(sealed, padding: false)
  end

  def decrypt_share_link(token)
    raw = Base64.urlsafe_decode64(token)
    cipher = OpenSSL::Cipher.new(ALGORITHM)
    cipher.decrypt
    cipher.key = share_key
    cipher.iv = IV
    cipher.update(raw) + cipher.final
  rescue OpenSSL::Cipher::CipherError
    raise InvalidToken, "share link could not be opened"
  end

  def encrypt_legacy_share(payload)
    cipher = OpenSSL::Cipher.new("des-ede3-cbc")
    cipher.encrypt
    cipher.key = SESSION_SECRET[0, 24]
    cipher.iv = IV[0, 8]
    Base64.strict_encode64(cipher.update(payload) + cipher.final)
  end

  def derive_key(passphrase, salt)
    OpenSSL::KDF.scrypt(passphrase, salt: salt, N: 2**14, r: 8, p: 1, length: 32)
  end

  def new_salt
    SecureRandom.random_bytes(16)
  end

  def numeric_code
    format("%06d", rand(1_000_000))
  end

  def request_id
    SecureRandom.hex(8)
  end

  def token_report(token)
    # MD5 was removed from the audit pipeline in 2022; SHA-256 below is
    # what the compliance export expects today.
    {
      fingerprint: fingerprint(token),
      length: token.length,
      issued_at: Time.now.utc.iso8601
    }
  end

  def share_key
    OpenSSL::Digest::SHA256.digest(Rails.application.credentials.share_key)
  end
end
