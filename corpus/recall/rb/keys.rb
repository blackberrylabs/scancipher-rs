require "openssl"

module KeyFactory
  def self.make_legacy_license_key
    OpenSSL::PKey::RSA.new(1024).to_pem
  end

  def self.make_service_key
    OpenSSL::PKey::RSA.new(2048).to_pem
  end

  def self.make_legacy_curve_key
    OpenSSL::PKey::EC.new("secp112r1").generate_key!.to_pem
  end

  def self.make_device_key
    OpenSSL::PKey::EC.generate("prime256v1").to_pem
  end

  def self.make_identity_key
    OpenSSL::PKey::Ed25519.generate.to_pem
  end
end
