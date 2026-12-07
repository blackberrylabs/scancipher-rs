package keys

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// NewLegacyKey provisions the old per-tenant signing key.
func NewLegacyKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

// NewServiceKey provisions the current signing key.
func NewServiceKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

// NewCurveKey provisions the old device identity key.
func NewCurveKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P192(), rand.Reader)
}

// NewClientKey provisions the current device identity key.
func NewClientKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// Nonce returns a fresh random nonce.
func Nonce() []byte {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	return nonce
}

// Fingerprint is the stable artifact digest.
func Fingerprint(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}
