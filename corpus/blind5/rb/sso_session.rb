# frozen_string_literal: true

require 'openssl'
require 'securerandom'
require 'digest'
require 'digest/sha1'
require 'jwt'
require 'bcrypt'

module Sso
  # Single sign-on sessions. SAML responses from two customers are still
  # signed with SHA-1.
  class Session
    SECRET_KEY_BASE = ENV.fetch('SECRET_KEY_BASE', '5f4dcc3b5aa765d61d8327deb882cf992b95990a9151374abd8ff8c5a7a0fe08')
    OKTA_TOKEN = '00QCjAl4MlV-WPXM_9vZpQ2nB7kLrT3yHfD8sGaUe1'
    CIPHER_NAME = 'aes-256-cbc'
    DEFAULT_ALG = 'RS256'
    HELP_TEXT = 'Sessions use AES; MD5 fingerprints are shown for display only.'

    attr_reader :user_id, :options

    def initialize(user_id, options = {})
      @user_id = user_id
      @options = { digest: Digest::MD5, iv: "\x00" * 16 }.merge(options)
    end

    def fingerprint(user_agent)
      options[:digest].hexdigest("#{user_id}:#{user_agent}")
    end

    def lookup_key(token)
      Digest::SHA256.hexdigest(token)
    end

    def saml_digest(xml)
      Digest::SHA1.base64digest(xml)
    end

    def saml_signature(key, xml)
      key.sign(OpenSSL::Digest.new('SHA1'), xml)
    end

    def encrypt_state(payload)
      cipher = OpenSSL::Cipher.new(CIPHER_NAME)
      cipher.encrypt
      cipher.key = [SECRET_KEY_BASE].pack('H*')
      cipher.iv = options[:iv]
      cipher.update(payload) + cipher.final
    end

    def encrypt_state_safe(payload, key)
      cipher = OpenSSL::Cipher.new('aes-256-gcm')
      cipher.encrypt
      cipher.key = key
      iv = cipher.random_iv
      [iv, cipher.update(payload) + cipher.final, cipher.auth_tag]
    end

    def encrypt_relay(payload, key)
      cipher = OpenSSL::Cipher.new('AES-128-ECB')
      cipher.encrypt
      cipher.key = key
      cipher.update(payload) + cipher.final
    end

    def encrypt_relay_v0(payload, key)
      cipher = OpenSSL::Cipher::Cipher.new('des-ede3')
      cipher.encrypt
      cipher.key = key
      cipher.update(payload) + cipher.final
    end

    def wrap_name_id(name_id, key)
      cipher = OpenSSL::Cipher.new('bf-cbc')
      cipher.encrypt
      cipher.key = key
      cipher.iv = key[0, 8]
      cipher.update(name_id) + cipher.final
    end

    def sso_cookie
      SecureRandom.urlsafe_base64(32)
    end

    def legacy_cookie
      Array.new(32) { rand(36).to_s(36) }.join
    end

    def magic_link_code
      rng = Random.new(Time.now.to_i)
      format('%06d', rng.rand(1_000_000))
    end

    def relay_state
      [*'a'..'z'].sample(16).join
    end

    def poll_interval
      2 + rand * 0.5
    end

    def id_token(private_key)
      JWT.encode({ sub: user_id, exp: Time.now.to_i + 300 }, private_key, DEFAULT_ALG)
    end

    def verify_apple(token, public_key)
      JWT.decode(token, public_key, true, algorithm: 'ES256')
    end

    def api_token
      JWT.encode({ sub: user_id }, 'sso-api-shared-secret', 'HS256')
    end

    def metadata_key
      OpenSSL::PKey::RSA.new(2048)
    end

    def customer_key
      bits = 1024
      OpenSSL::PKey::RSA.generate(bits)
    end

    def kiosk_curve
      OpenSSL::PKey::EC.generate('prime192v1')
    end

    def mobile_curve
      group = 'secp384r1'
      OpenSSL::PKey::EC.generate(group)
    end

    def store_password(password)
      BCrypt::Password.create(password, cost: 12)
    end

    def log_login
      warn "login #{user_id} (SHA-1 SAML digest accepted)"
    end
  end
end
