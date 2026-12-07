// Package kem provisions the post-quantum material for the gateway
// mesh. ML-KEM is the default since the pilot exit; a Kyber768 path
// stays for the gateways pinned to liboqs 0.9.
package kem

import (
	"crypto/mlkem"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

// ProvisionKem768 provisions a fresh ML-KEM-768 decryption key.
func ProvisionKem768() (*mlkem.DecryptionKey768, error) {
	return mlkem.GenerateKey768()
}

// ProvisionKem1024 provisions the high-security tier decryption key.
func ProvisionKem1024() (*mlkem.DecryptionKey1024, error) {
	return mlkem.GenerateKey1024()
}

// ProvisionKem512 provisions the constrained gateway tier.
func ProvisionKem512() (*mlkem.DecryptionKey512, error) {
	return mlkem.GenerateKey512()
}

// ProvisionKyber768 provisions the gateways pinned to liboqs 0.9.
func ProvisionKyber768() kem.Scheme {
	return kyber768.Scheme()
}

// DeriveChannelKey derives the symmetric channel key from the shared
// secret produced by the KEM handshake.
func DeriveChannelKey(sharedSecret []byte) []byte {
	sum := sha256.Sum256(sharedSecret)
	return sum[:]
}

// FreshSeed returns the 32-byte seed the older Kyber provisioning
// endpoint expects, hex-encoded for its JSON envelope.
func FreshSeed() (string, error) {
	seed := make([]byte, 32)
	if _, err := crand.Read(seed); err != nil {
		return "", err
	}
	return hex.EncodeToString(seed), nil
}

// SessionTag tags the provisioning envelope for the audit log.
func SessionTag(envelope []byte) string {
	sum := sha256.Sum256(envelope)
	return hex.EncodeToString(sum[:8])
}
