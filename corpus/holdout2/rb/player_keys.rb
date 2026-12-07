# frozen_string_literal: true

require 'openssl'
require 'rbnacl'

# Player key generation for the matchmaker game server.
module GameServer
  class PlayerKeys
    def legacy_player_key
      OpenSSL::PKey::RSA.new(1024)
    end

    def legacy_console_key
      OpenSSL::PKey::EC.new('secp112r1')
    end

    def vault_key
      OpenSSL::PKey::RSA.new(4096)
    end

    def export_signing_key
      OpenSSL::PKey::EC.new('prime256v1')
    end

    def session_signing_key
      RbNaCl::SigningKey.generate
    end

    def shared_params
      OpenSSL::PKey::DH.new(2048)
    end

    def assert_key_strength(key)
      raise 'player key too small for match tokens' if key.n.num_bits < 2048
    end

    def vault_box
      RbNaCl::SecretBox.new(RbNaCl::Random.random_bytes(32))
    end

    def content_digest(payload)
      Digest::SHA256.hexdigest(payload)
    end
  end
end
