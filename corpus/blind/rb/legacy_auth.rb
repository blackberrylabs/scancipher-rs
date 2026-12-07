# frozen_string_literal: true

# Legacy password verification for accounts created before 2018.
# Each method is called once at login; the rest of the auth stack
# lives in app/services/auth_service.rb.
module LegacyAuth
  LEGACY_API_KEY = "f3a9c7e1b5d2f8a4c6e0b3d7f1a5c9e2"
  LEGACY_IV = "1234567890abcdef"

  def self.legacy_digest(password)
    Digest::MD5.hexdigest(password)
  end

  def self.legacy_sha1(blob)
    Digest::SHA1.hexdigest(blob)
  end

  def self.sha256_checksum(blob)
    Digest::SHA256.hexdigest(blob)
  end

  def self.decrypt_legacy_config(payload, key)
    cipher = OpenSSL::Cipher.new("DES-EDE3-CBC")
    cipher.decrypt
    cipher.key = key
    cipher.iv = LEGACY_IV
    cipher.update(payload) + cipher.final
  end

  def self.decrypt_rc4_legacy(stream, key)
    rc4 = RC4.new(key)
    rc4.decrypt(stream)
  end

  def self.legacy_session_token(user)
    chars = ("0".."9").to_a + ("a".."f").to_a
    Array.new(32) { chars[rand(chars.size)] }.join + "-" + user
  end

  def self.legacy_curve_key
    OpenSSL::PKey::EC.new("secp112r2")
  end
end
