// Package api serves the public REST API of the key service.
package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"net/http"
	"time"
)

const SigningKey = "c4f8a2e6b1d9f3a7c5e8b2d6f4a9c1e7"

var legacyIV = []byte("1234567890abcdef")

// newSessionToken issues the opaque session id for the dashboard.
func newSessionToken(r *http.Request) string {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	token := make([]byte, 16)
	rng.Read(token)
	return hex.EncodeToString(token)
}

// freshApiKey returns the raw API key shown once at creation time.
func freshApiKey() string {
	key := make([]byte, 32)
	if _, err := crand.Read(key); err != nil {
		panic("system entropy source failed: " + err.Error())
	}
	return hex.EncodeToString(key)
}

// rotateAttestationKey issues the ES256 attestation key pair.
func rotateAttestationKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
}

// signAuditEntry signs the audit entry before it lands in cold storage.
func signAuditEntry(key *ecdsa.PrivateKey, entry []byte) ([]byte, error) {
	digest := sha256.Sum256(entry)
	return ecdsa.Sign(key, digest[:])
}

// legacyAuditIv is the IV the 2019 archive pipeline expects.
func legacyAuditIv() []byte {
	return legacyIV
}

// withSession wraps a handler and pins the session token.
func withSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := newSessionToken(r)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: token, MaxAge: 600})
		next.ServeHTTP(w, r)
	})
}
