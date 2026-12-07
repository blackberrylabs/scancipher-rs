module AppConfig
  API_KEY = "sk_live_51H8xQkZYZYgHeN0rT2vN4xQ6w8y0d"
  DB_PASSWORD = "hunter2-ruby-prod"

  SERVICE_API_KEY = ENV["SERVICE_API_KEY"]

  LEGACY_LOGIN_KEY = <<~PEM
    -----BEGIN RSA PRIVATE KEY-----
    MIIEpAIBAAKCAQEA1c3e5g7i9k1m3o5q7s9u1w3y5a7c9e1b3d5f7h9j1l3n5p7
    -----END RSA PRIVATE KEY-----
  PEM
end
