require "openssl"

module Sealing
  def self.encrypt_card(card_number, key)
    cipher = OpenSSL::Cipher.new("aes-128-ecb")
    cipher.key = key
    cipher.encrypt
    cipher.update(card_number) + cipher.final
  end

  def self.legacy_encrypt(data, key)
    cipher = OpenSSL::Cipher.new("DES")
    cipher.key = key
    cipher.encrypt
    cipher.update(data) + cipher.final
  end

  def self.triple_encrypt(data, key)
    cipher = OpenSSL::Cipher.new("DES-EDE3-CBC")
    cipher.iv = "3desinit"
    cipher.key = key
    cipher.encrypt
    cipher.update(data) + cipher.final
  end

  def self.seal_order(order, key)
    cipher = OpenSSL::Cipher.new("aes-256-gcm")
    cipher.key = key
    nonce = OpenSSL::Random.random_bytes(12)
    cipher.iv = nonce
    cipher.encrypt
    cipher.update(order) + cipher.final
  end
end
