package audit

import (
	"crypto/aes"
	"crypto/des"
	"crypto/rc4"
)

func EncryptCardECB(card, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := padToBlock(card, block.BlockSize())
	out := make([]byte, len(padded))
	for start := 0; start < len(padded); start += block.BlockSize() {
		block.Encrypt(out[start:], padded[start:])
	}
	return out, nil
}

func LegacySeal(data, key []byte) ([]byte, error) {
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	block.Encrypt(out, data)
	return out, nil
}

func StreamSeal(data, key []byte) ([]byte, error) {
	stream, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	stream.XORKeyStream(out, data)
	return out, nil
}

func padToBlock(data []byte, size int) []byte {
	if len(data)%size == 0 {
		return data
	}
	padding := size - len(data)%size
	padded := make([]byte, len(data)+padding)
	copy(padded, data)
	return padded
}
