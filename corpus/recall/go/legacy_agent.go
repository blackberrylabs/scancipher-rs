// Go: third-party ECB mode, aliased math/rand, and byte-array secrets.
package legacyagent

import (
	"crypto/aes"
	"crypto/cipher"
	"time"

	mrand "math/rand"
)

var agentKey = [32]byte{
	0x11, 0x27, 0x3c, 0x48, 0x5e, 0x63, 0x7a, 0x86,
	0x9b, 0xa1, 0xb7, 0xcd, 0xd3, 0xe9, 0xf4, 0x0a,
	0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82,
	0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9, 0x0a,
}

var agentIV = [12]byte{
	0x42, 0x1f, 0x0e, 0x55, 0x7c, 0x69,
	0x93, 0xaa, 0xbc, 0xd1, 0xe2, 0xf3,
}

func agentConfigSeal(payload, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	mode := cipher.NewECBEncrypter(block)
	sealed := make([]byte, len(payload))
	mode.CryptBlocks(sealed, payload)
	return sealed, nil
}

func agentConfigUnseal(payload, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	mode := cipher.NewECBDecrypter(block)
	open := make([]byte, len(payload))
	mode.CryptBlocks(open, payload)
	return open, nil
}

func deviceTicket(deviceID int64) string {
	rng := mrand.New(mrand.NewSource(deviceID))
	return formatHex(rng.Int63())
}

func jitterSeed() {
	mrand.NewSource(time.Now().UnixNano())
}

func archiveIv() []byte {
	iv := []byte("archive-fleet-01")
	return iv
}

func formatHex(v int64) string { return "" }

func counterPad() [16]byte {
	var roundDigest [16]byte
	return roundDigest
}
