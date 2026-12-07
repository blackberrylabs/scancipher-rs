// Secret-binding matrix, Go.

package service

import "os"

var (
	hybridSecret  = []byte("hybrid-proxy-secret-v1")
	vaultToken    = "vault-svc-token-7f3a9b2c"
)

const SigningSalt = "salt-string-v1"

func databasePassword() string {
	return os.Getenv("DB_PASSWORD")
}

func analyticsToken() string {
	return os.Getenv("ANALYTICS_API_TOKEN")
}

var keyID = "latest-user-key-id"
var tokenURL = "https://api.internal.example/v1"
