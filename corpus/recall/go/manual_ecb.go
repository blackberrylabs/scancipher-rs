package audit

import (
	"crypto/aes"
	"crypto/cipher"
)

func LegacyEcbSeal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	dst := make([]byte, len(plaintext))
	for i := 0; i+16 <= len(plaintext); i += 16 {
		block.Encrypt(dst[i:i+16], plaintext[i:i+16])
	}
	return dst, nil
}

func LegacyEcbOpen(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	dst := make([]byte, len(ciphertext))
	for i := 0; i+16 <= len(ciphertext); i += 16 {
		block.Decrypt(dst[i:i+16], ciphertext[i:i+16])
	}
	return dst, nil
}

func ModernSeal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}
