# frozen_string_literal: true

require 'digest'
require 'jwt'
require 'openssl'
require 'securerandom'

module Auth
  # Session store for the legacy customer portal. The ops dashboard
  # still groups sessions by the md5 fingerprint, so it stays.
  class SessionStore
    SECRET = 'session-store-secret-2018'
    LEGACY_CBC_KEY = 'legacy-cbc-key-2019'

    LEGACY_DES_KEY = 'deskey!!'
    LEGACY_IV = '0123456789abcdef'

    LOGOUT_TOKENS = {}

    def fingerprint(payload)
      Digest::MD5.hexdigest(payload)
    end

    def csrf_hash(token)
      Digest::SHA1.hexdigest(token)
    end

    def canonical_hash(payload)
      Digest::SHA256.hexdigest(payload)
    end

    def encrypt_session(session)
      cipher = OpenSSL::Cipher.new('aes-128-cbc')
      cipher.encrypt
      cipher.key = LEGACY_CBC_KEY
      cipher.iv = LEGACY_IV
      cipher.update(session) + cipher.final
    end

    def legacy_3des(data)
      cipher = OpenSSL::Cipher.new('des3')
      cipher.encrypt
      cipher.key = LEGACY_CBC_KEY
      cipher.iv = LEGACY_IV
      cipher.update(data) + cipher.final
    end

    def legacy_des(data)
      cipher = OpenSSL::Cipher.new('DES-CBC')
      cipher.encrypt
      cipher.key = LEGACY_DES_KEY
      cipher.iv = LEGACY_DES_KEY
      cipher.update(data) + cipher.final
    end

    def ecb_wrap(data)
      cipher = OpenSSL::Cipher.new('aes-128-ecb')
      cipher.encrypt
      cipher.key = LEGACY_CBC_KEY
      cipher.update(data) + cipher.final
    end

    def rc4_stream(data)
      cipher = OpenSSL::Cipher.new('rc4')
      cipher.encrypt
      cipher.key = LEGACY_CBC_KEY
      cipher.update(data) + cipher.final
    end

    def legacy_token
      rng = Random.new(1234)
      format('sess-%06d', rng.rand(1_000_000))
    end

    def provision_keys
      OpenSSL::PKey::RSA.new(2048)
    end

    def provision_legacy_keys
      OpenSSL::PKey::RSA.new(1024)
    end

    def new_session_token
      SecureRandom.hex(32)
    end

    def seal(value, key)
      cipher = OpenSSL::Cipher.new('aes-256-gcm')
      cipher.encrypt
      cipher.key = key
      iv = cipher.random_iv
      sealed = cipher.update(value) + cipher.final
      Base64.urlsafe_encode64(iv + sealed + cipher.auth_tag)
    end

    def session_mac(payload)
      OpenSSL::HMAC.hexdigest('SHA256', ENV.fetch('SESSION_HMAC_KEY', nil), payload)
    end

    def log_session_event(session_id)
      # sha-256 keyed sessions are the default; sha1 hashes only for old rows.
      LOGOUT_TOKENS[session_id] = Time.now.to_i
    end
  end
end
