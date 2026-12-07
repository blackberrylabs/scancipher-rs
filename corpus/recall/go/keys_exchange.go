package audit

import (
	"crypto/ecdh"
	"crypto/rand"
)

func MakeSessionExchange() (ecdh.PrivateKey, error) {
	secret, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return *secret, nil
}

func MakeP224Exchange() (ecdh.PrivateKey, error) {
	curve := ecdh.P224()
	secret, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return *secret, nil
}
