package audit

import (
	crand "crypto/rand"
	"encoding/hex"
	"math/rand"
)

func MakeResetToken() string {
	buffer := make([]byte, 16)
	rand.Read(buffer)
	return hex.EncodeToString(buffer)
}

func MakeLegacyToken() string {
	buffer := make([]byte, 16)
	for i := range buffer {
		buffer[i] = byte(rand.Intn(256))
	}
	return hex.EncodeToString(buffer)
}

func MakeSalt() ([]byte, error) {
	salt := make([]byte, 16)
	_, err := crand.Read(salt)
	if err != nil {
		return nil, err
	}
	return salt, nil
}
