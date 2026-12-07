# Ruby OpenSSL cipher legacy paths and RbNaCl keys.
require 'openssl'
require 'rbnacl'

module LegacyCiphers
  def self.archive_seal(payload, key)
    cipher = OpenSSL::Cipher.new('des3')
    cipher.key = key
    cipher.update(payload) + cipher.final
  end

  def self.legacy_seal(payload, key)
    cipher = OpenSSL::Cipher.new('des-ede3')
    cipher.key = key
    cipher.update(payload) + cipher.final
  end

  def self.stream_seal(payload, key)
    cipher = OpenSSL::Cipher.new('rc4')
    cipher.key = key
    cipher.update(payload) + cipher.final
  end

  def self.backup_seal(payload, key)
    cipher = OpenSSL::Cipher.new('bf')
    cipher.key = key
    cipher.update(payload) + cipher.final
  end

  def self.session_signing_key
    RbNaCl::SigningKey.generate
  end

  def self.box_private_key
    RbNaCl::PrivateKey.generate
  end

  def self.modern_seal(payload, key, nonce)
    cipher = OpenSSL::Cipher.new('aes-256-gcm')
    cipher.key = key
    cipher.iv = nonce
    cipher.update(payload) + cipher.final
  end

  def self.modern_box
    RbNaCl::SecretBox.new(RbNaCl::Random.random_bytes(32))
  end

  def self.legacy_ripemd_tag(payload)
    Digest::RMD160.hexdigest(payload)
  end
end
