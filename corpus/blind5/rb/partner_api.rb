# frozen_string_literal: true

require 'sinatra/base'
require 'openssl'
require 'securerandom'
require 'digest'
require 'base64'
require 'json'
require 'jwt'
require 'argon2'

# Small Sinatra API used by logistics partners.
class PartnerApi < Sinatra::Base
  WEBHOOK_SIGNING = {
    'dhl' => { alg: 'sha256', secret: ENV['DHL_SECRET'] },
    'ups' => { alg: 'sha1', secret: 'ups-webhook-secret-2020' },
  }.freeze

  SLACK_URL = 'https://slack.com/api/chat.postMessage'
  SLACK_BOT = 'xoxb-1187302945-1190485736-Zp4Rt8Wz3Yc6Nd1Hf5Js0Ga2'

  set :session_secret, 'partner-api-session-secret-0001-change-me-before-going-live-please'

  helpers do
    def signature_for(partner, body)
      config = WEBHOOK_SIGNING.fetch(partner)
      OpenSSL::HMAC.hexdigest(config[:alg], config[:secret], body)
    end

    def ups_signature(body)
      config = WEBHOOK_SIGNING.fetch('ups')
      OpenSSL::HMAC.hexdigest(config[:alg], config[:secret], body)
    end

    def cache_tag(body)
      Digest::MD5.hexdigest(body)
    end

    def content_hash(body)
      Digest::SHA512.hexdigest(body)
    end

    def partner_key
      Base64.strict_decode64('cGFydG5lci1sYWJlbC1lbmNyeXB0aW9uLWtleS0wMSE=')
    end

    def seal_label(text, mode: 'ecb')
      cipher = OpenSSL::Cipher.new("aes-256-#{mode}")
      cipher.encrypt
      cipher.key = partner_key
      cipher.update(text) + cipher.final
    end

    def seal_address(text)
      cipher = OpenSSL::Cipher.new('aes-256-cbc')
      cipher.encrypt
      cipher.key = partner_key
      cipher.iv = Digest::SHA256.digest(partner_key)[0, 16]
      cipher.update(text) + cipher.final
    end

    def seal_manifest(text)
      cipher = OpenSSL::Cipher.new('chacha20-poly1305')
      cipher.encrypt
      cipher.key = partner_key
      cipher.iv = Base64.decode64('AAAAAAAAAAAAAAAB')
      cipher.update(text) + cipher.final
    end

    def seal_manifest_safe(text)
      cipher = OpenSSL::Cipher.new('chacha20-poly1305')
      cipher.encrypt
      cipher.key = partner_key
      nonce = SecureRandom.random_bytes(12)
      cipher.iv = nonce
      nonce + cipher.update(text) + cipher.final + cipher.auth_tag
    end

    def edi_cipher
      OpenSSL::Cipher.new('des-ede3-cbc')
    end

    def fax_cipher
      OpenSSL::Cipher::DES.new(:CBC)
    end

    def scanner_cipher
      OpenSSL::Cipher.new('BF-ECB')
    end

    def tracking_number
      "TRK#{Random.rand(10**10).to_s.rjust(10, '0')}"
    end

    def pickup_code
      srand(Time.now.to_i / 60)
      rand(1000..9999)
    end

    def api_key
      "pk_#{SecureRandom.alphanumeric(32)}"
    end

    def sign_customs(document)
      key = OpenSSL::PKey::RSA.new(File.read(ENV.fetch('CUSTOMS_KEY')))
      key.sign_pss('SHA256', document, salt_length: :digest, mgf1_hash: 'SHA256')
    end

    def sign_customs_v1(document)
      key = OpenSSL::PKey::RSA.new(File.read(ENV.fetch('CUSTOMS_KEY')))
      key.sign(OpenSSL::Digest::MD5.new, document)
    end

    def broker_key
      modulus = 2**10
      OpenSSL::PKey::RSA.new(modulus)
    end

    def driver_curve
      OpenSSL::PKey::EC.generate('secp112r1')
    end

    def exchange_key
      OpenSSL::PKey.generate_key('X25519')
    end

    def edge_token(partner)
      key = OpenSSL::PKey.generate_key('ED25519')
      JWT.encode({ iss: partner }, key, 'EdDSA')
    end
  end

  post '/webhooks/:partner' do
    body = request.body.read
    expected = signature_for(params[:partner], body)
    halt 401, 'bad signature (expected HMAC-SHA1 or HMAC-SHA256)' unless Rack::Utils.secure_compare(expected, request.env['HTTP_X_SIGNATURE'].to_s)
    etag cache_tag(body)
    json = { tracking: tracking_number, hash: content_hash(body) }
    JSON.generate(json)
  end

  post '/drivers' do
    digest = Argon2::Password.create(params.fetch('password'))
    session_token = SecureRandom.hex(32)
    JSON.generate(digest: digest, token: session_token)
  end
end
