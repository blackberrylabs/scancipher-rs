require "openssl"

module LegacySealing
  def self.blowfish_encrypt(data, key)
    cipher = OpenSSL::Cipher.new("BF-CBC")
    cipher.iv = "bfinit!!"
    cipher.key = key
    cipher.encrypt
    cipher.update(data) + cipher.final
  end

  def self.rc4_encrypt(data, key)
    cipher = OpenSSL::Cipher.new("RC4")
    cipher.key = key
    cipher.encrypt
    cipher.update(data) + cipher.final
  end
end
