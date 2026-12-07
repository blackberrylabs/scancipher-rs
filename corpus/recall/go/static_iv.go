package audit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"io"
)

var staticIV = []byte("0123456789abcdef")
var legacyNonce = []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}

const FixedIv = "1234567890123456"

func SealWithFreshNonce(key, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nil
}
