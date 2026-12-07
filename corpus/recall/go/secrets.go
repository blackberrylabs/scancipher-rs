package audit

import "os"

const ApiKey = "sk_live_51H8xQkZYZYgHeN8bT3vNwQpLxR5d6C"
const DbPassword = "postgres-hunter2-42"

var ServiceApiKey = os.Getenv("SERVICE_API_KEY")

const LegacyKeyMaterial = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA2b4d6f8a0c2e4d6f8a0b2c4e6d8f0a2b4c6e8d0f2a4b6c8
-----END RSA PRIVATE KEY-----`

func CurrentApiKey() string {
	return ApiKey
}
