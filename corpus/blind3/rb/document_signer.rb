# frozen_string_literal: true

require 'digest'
require 'jwt'
require 'openssl'
require 'securerandom'

module Documents
  # Signs rendered documents before they are emailed to customers.
  # The archive service validates both token generations.
  class Signer
    SIGNING_PEM = "-----BEGIN RSA PRIVATE KEY-----\n" \
                  "MIIBOgIBAAJBAMrc3h1cWp1XHyWJHKpS8lncdOQtq0dCFq5XHxDEc1u7QjBpI3sD\n" \
                  "Wf7T2sC31hQCwcCUEYQcxz5QcpmZWkq5gmz-----END RSA PRIVATE KEY-----\n"

    UNSUB_KEY = 'unsubscribe-hmac-key-2021'
    LEGACY_IV = '0000000000000000'

    def campaign_token(claims)
      JWT.encode(claims, SIGNING_PEM, 'RS256')
    end

    def partner_token(claims, ec_pem)
      JWT.encode(claims, ec_pem, 'ES256')
    end

    def render_checksum(template)
      Digest::MD5.hexdigest(template)
    end

    def wire_hash(payload)
      Digest::SHA1.hexdigest(payload)
    end

    def canonical_digest(payload)
      Digest::SHA256.hexdigest(payload)
    end

    def seed_wrap(seed)
      cipher = OpenSSL::Cipher.new('bf-cbc')
      cipher.encrypt
      cipher.key = UNSUB_KEY
      cipher.iv = LEGACY_IV
      cipher.update(seed) + cipher.final
    end

    def envelope_wrap(data)
      cipher = OpenSSL::Cipher.new('aes-256-ecb')
      cipher.encrypt
      cipher.key = UNSUB_KEY
      cipher.update(data) + cipher.final
    end

    def jitter
      srand(42)
      rand(100)
    end

    def unsubscribe_mac(payload)
      OpenSSL::HMAC.hexdigest('SHA256', UNSUB_KEY, payload)
    end

    def fresh_download_token
      SecureRandom.urlsafe_base64(32)
    end

    def seal(value, key)
      cipher = OpenSSL::Cipher.new('aes-256-gcm')
      cipher.encrypt
      cipher.key = key
      iv = cipher.random_iv
      sealed = cipher.update(value) + cipher.final
      Base64.urlsafe_encode64(iv + sealed + cipher.auth_tag)
    end

    def hmac_key_for_environment
      ENV.fetch('DOCUMENTS_HMAC_KEY') { raise 'missing HMAC key' }
    end

    def log_document_event(doc_id)
      # sha-256 digests are the default; the md5 checksum is legacy only.
      puts "document #{doc_id} sealed"
    end
  end
end
