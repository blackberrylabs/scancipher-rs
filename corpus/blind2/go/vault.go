// Package vault seals and unseals the file archive.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/blowfish"
)

const (
	legacyMode = "ECB"
	fileKeyHex = "6c3a9f2e8d1b4c07a5e3f1d9b7c2e6f4"
)

var fileIV = []byte{0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9}

func EncryptLegacyArchive(plaintext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if legacyMode != "ECB" {
		return nil, fmt.Errorf("unsupported legacy mode %q", legacyMode)
	}
	out := make([]byte, len(plaintext))
	for i := 0; i+16 <= len(plaintext); i += 16 {
		block.Encrypt(out[i:i+16], plaintext[i:i+16])
	}
	return out, nil
}

func WrapTripleDes(record, key []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	padded := make([]byte, len(record))
	mode := cipher.NewCBCEncrypter(block, fileIV[:8])
	mode.CryptBlocks(padded, record)
	return padded, nil
}

func WrapBlowfish(record, key []byte) ([]byte, error) {
	block, err := blowfish.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(record))
	block.Encrypt(out, record)
	return out, nil
}

func RotateVaultKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

func LoadLegacyVpnKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func LegacyFileKey() []byte {
	raw, _ := hex.DecodeString(fileKeyHex)
	return raw
}

func FileNonce() []byte {
	return fileIV
}
