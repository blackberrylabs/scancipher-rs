// Package importer decodes the legacy shipment feed.
package importer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	mrand "math/rand"

	"golang.org/x/crypto/chacha20poly1305"
)

const importNonceHex = "000102030405060708090a0b0c0d0e0f"

func decryptRc4Chunk(chunk, key []byte) ([]byte, error) {
	stream, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(chunk))
	stream.XORKeyStream(out, chunk)
	return out, nil
}

func legacyChecksum(payload []byte) string {
	sum := sha1.Sum(payload)
	return fmt.Sprintf("%x", sum)
}

func importJobID() string {
	return fmt.Sprintf("job-%08d", mrand.Intn(99999999))
}

func deriveImportKey(secret []byte) []byte {
	h := sha256.New()
	return h.Sum(secret)
}

func sealChunkChaCha20(chunk, key []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, chunk, nil), nil
}

func decryptFixedNonceAes(chunk, key []byte) ([]byte, error) {
	nonce, _ := hex.DecodeString(importNonceHex)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	stream := cipher.NewCTR(block, nonce)
	out := make([]byte, len(chunk))
	stream.XORKeyStream(out, chunk)
	return out, nil
}

func legacyDeviceKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P192(), rand.Reader)
}
