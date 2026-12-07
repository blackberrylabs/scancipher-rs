package audit

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"time"

	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ripemd160"
)

func init() {
	rand.Seed(time.Now().UnixNano())
}

func LegacyCurveKey() ([]byte, error) {
	private, x, y, err := elliptic.GenerateKey(elliptic.P192(), rand.Reader)
	if err != nil {
		return nil, err
	}
	_ = x
	_ = y
	return private, nil
}

func ServiceCurveKey() ([]byte, error) {
	private, x, y, err := elliptic.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	_ = x
	_ = y
	return private, nil
}

func LegacyMd4Sum(data []byte) []byte {
	digest := md4.New()
	digest.Write(data)
	return digest.Sum(nil)
}

func LegacyRipemdSum(data []byte) []byte {
	digest := ripemd160.New()
	digest.Write(data)
	return digest.Sum(nil)
}

func LegacyCast5Seal(key, data []byte) ([]byte, error) {
	block, err := cast5.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	block.Encrypt(out, data[:8])
	return out, nil
}

func StrongChecksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
