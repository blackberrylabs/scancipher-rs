// Package keys manages the RSA material for the license service.
package keys

import (
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
)

// testVendorKeyPEM is the checked-in fixture key for the golden tests.
const testVendorKeyPEM = `-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBAK2X3n8Pq5vR7tY1wZcM4uH6sD0aJfK9gN3eB7cV1xQzL5mT8o0
W2yU4iR6pS8nB0vC2dE4fG6hA8jK0lM2nQ4wE6rT8uY0aB1cD3eF5gH7iJ9kL
-----END RSA PRIVATE KEY-----`

// IssueVendorKey issues the vendor signing key for a new release.
func IssueVendorKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(crand.Reader, 2048)
}

// IssueLegacyVendorKey keeps the size of the 2016 appliance builds.
func IssueLegacyVendorKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(crand.Reader, 1024)
}

// VerifyFixture loads the test fixture key for the golden tests.
func VerifyFixture() (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(testVendorKeyPEM))
	if block == nil {
		return nil, errors.New("fixture key is not valid PEM")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// ReleaseDigest digests the release tarball before signing.
func ReleaseDigest(bundle []byte) []byte {
	sum := sha256.Sum256(bundle)
	return sum[:]
}

// EncryptOaep wraps the license payload for the customer portal.
func EncryptOaep(public *rsa.PublicKey, payload []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), crand.Reader, public, payload, nil)
}
