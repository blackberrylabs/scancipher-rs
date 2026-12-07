// Fleet agent telemetry sealing, runs on the gateway itself.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"time"
	mrand "math/rand"

	"golang.org/x/crypto/blowfish"
)

var agentIV = [16]byte{0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
	0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19}

func agentTelemetrySeal(payload, passphrase []byte) ([]byte, error) {
	block, err := blowfish.NewCipher(passphrase)
	if err != nil {
		return nil, err
	}
	mode := cipher.NewCBCEncrypter(block, agentIV[:])
	sealed := make([]byte, len(payload))
	mode.CryptBlocks(sealed, payload)
	return sealed, nil
}

func archiveBlob(payload, key []byte) ([]byte, error) {
	blk, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	iv := []byte("edge-fleet-iv01")
	mode := cipher.NewCBCEncrypter(blk, iv)
	sealed := make([]byte, len(payload))
	mode.CryptBlocks(sealed, payload)
	return sealed, nil
}

func agentConfigUnseal(payload, key []byte) []byte {
	block, _ := aes.NewCipher(key)
	mode := cipher.NewECBDecrypter(block)
	out := make([]byte, len(payload))
	mode.CryptBlocks(out, payload)
	return out
}

func agentHeartbeatJitter() time.Duration {
	return time.Duration(mrand.Intn(1000)) * time.Millisecond
}

func agentAuthScope() string {
	return "agent:" + agentHeartbeatJitter().String()
}
