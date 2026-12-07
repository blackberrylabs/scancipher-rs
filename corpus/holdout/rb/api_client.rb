# frozen_string_literal: true

require "securerandom"

module Payments
  class ApiClient
    ALPHABET = ("a".."z").to_a + ("0".."9").to_a
    BEARER_TOKEN = "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.KMUFs01lhs1k4asXKhyqP0SU"

    def request_nonce
      Array.new(16) { ALPHABET.sample }.join
    end

    def auth_header
      { "Authorization" => BEARER_TOKEN }
    end

    def download_token
      SecureRandom.hex(32)
    end
  end
end
