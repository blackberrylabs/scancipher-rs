// Key material generation for the edge fleet tooling.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func legacyLeafKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func legacyConsoleKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P192(), rand.Reader)
}

func fleetClientKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 4096)
}

func fleetHandshake() (*ecdh.PrivateKey, error) {
	curve := ecdh.X25519()
	return curve.GenerateKey(rand.Reader)
}

func enrollmentKey(seed []byte) (*mlkem.DecapsulationKey768, error) {
	return mlkem.NewDecapsulationKey768(seed)
}

func agentSeed() []byte {
	seed := make([]byte, 32)
	rand.Read(seed)
	return seed
}

func ticketSeal(ticket, key, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, ticket, nil), nil
}

func ticketDigest(ticket []byte) [sha256.Size]byte {
	return sha256.Sum256(ticket)
}
