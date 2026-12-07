require "securerandom"

module Tokens
  CHARSET = Array("a".."z") + Array("0".."9")

  def self.make_reset_token
    Array.new(32) { CHARSET.sample }.join
  end

  def self.make_session_id
    (0...32).map { CHARSET[rand(CHARSET.size)] }.join
  end

  def self.make_api_token
    SecureRandom.hex(32)
  end

  def self.make_request_id
    SecureRandom.uuid
  end
end
