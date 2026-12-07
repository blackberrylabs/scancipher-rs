package audit

import (
	oqs "github.com/open-quantum-safe/liboqs-go/oqs"
)

func KyberEncapsulate(publicKey []byte) ([]byte, []byte, error) {
	kem := oqs.KeyEncapsulation{}
	if err := kem.Init("Kyber768", nil, 0); err != nil {
		return nil, nil, err
	}
	ciphertext, sharedSecret, err := kem.EncapsulateSecret(publicKey)
	if err != nil {
		return nil, nil, err
	}
	return ciphertext, sharedSecret, nil
}

func DilithiumSign(message, secretKey []byte) ([]byte, error) {
	signature := oqs.Signature{}
	if err := signature.Init("Dilithium2", nil, 0); err != nil {
		return nil, err
	}
	signed, err := signature.Sign(message, secretKey)
	if err != nil {
		return nil, err
	}
	return signed, nil
}
