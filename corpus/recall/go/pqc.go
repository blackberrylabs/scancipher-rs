package audit

import (
	"crypto/mlkem"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

func MakeMlKemKeyPair() ([]byte, []byte) {
	privateKey, err := mlkem.GenerateKey()
	if err != nil {
		panic(err)
	}
	return privateKey.Public().Bytes(), privateKey.Bytes()
}

func MakeDilithiumKeyPair() (mode3.PublicKey, mode3.PrivateKey) {
	publicKey, privateKey := mode3.GenerateKey()
	return publicKey, privateKey
}
