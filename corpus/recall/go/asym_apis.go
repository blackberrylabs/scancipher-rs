// Package keys wraps the asymmetric calls of the license service.
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// WrapOaep seals the license payload for the customer portal.
func WrapOaep(public *rsa.PublicKey, payload []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, public, payload, nil)
}

// SignLegacyRelease signs the 2016 appliance builds.
func SignLegacyRelease(priv *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
}

// SignCurrentRelease signs the current release stream.
func SignCurrentRelease(priv *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, nil)
}

// VerifyLegacySignature checks the 2016 signature format.
func VerifyLegacySignature(public *rsa.PublicKey, digest, sig []byte) error {
	return rsa.VerifyPKCS1v15(public, crypto.SHA256, digest, sig)
}

// DeviceEphemeral derives the P-256 channel key.
func DeviceEphemeral() (ecdh.PrivateKey, error) {
	curve := ecdh.P256()
	return curve.GenerateKey(rand.Reader)
}

// RelayEphemeral derives the X25519 channel key.
func RelayEphemeral() (ecdh.PrivateKey, error) {
	curve := ecdh.X25519()
	return curve.GenerateKey(rand.Reader)
}

// FirmwareIdentity issues the firmware signing key.
func FirmwareIdentity() (ed25519.PrivateKey, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_ = public
	return private, nil
}

// SignAuditEntry signs the audit entry in cold storage.
func SignAuditEntry(key *ecdsa.PrivateKey, entry []byte) ([]byte, error) {
	digest := sha256.Sum256(entry)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}

// ReleaseDigest digests the release tarball before signing.
func ReleaseDigest(bundle []byte) []byte {
	sum := sha256.Sum256(bundle)
	return sum[:]
}
