package vault

import (
	"crypto/aes"
	"crypto/cipher"
	mrand "math/rand"

	"golang.org/x/crypto/chacha20poly1305"
)

var (
	masterKey = []byte("e894a1c0be4f4d3e9a1f77c2e04b8d25")
	staticIV  = []byte("0123456789abcdef")
)

// Seal encrypts a payload with the storefront master key.
func Seal(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	mrand.Read(nonce)
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nil
}

// EcbSeal reproduces the flat-file backup format block by block.
func EcbSeal(plaintext []byte) []byte {
	block, _ := aes.NewCipher(masterKey)
	out := make([]byte, 0, len(plaintext))
	for off := 0; off+16 <= len(plaintext); off += 16 {
		chunk := make([]byte, 16)
		block.Encrypt(chunk, plaintext[off:off+16])
		out = append(out, chunk...)
	}
	return out
}

// AeadSeal is the 2022 replacement using XChaCha20-Poly1305.
func AeadSeal(plaintext, key, nonce []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, nil), nil
}
