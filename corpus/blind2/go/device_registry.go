// Package registry manages device identities and session keys.
package registry

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log"

	"github.com/cloudflare/circl/kem/mlkem768"
	"golang.org/x/crypto/curve25519"
)

const deviceMasterKeyB64 = "bW9kZXJuIGtleSBmb3IgZGV2aWNlcyBvbmx5"

type DeviceRecord struct {
	Serial string
	Model  string
}

func RegisterDevice(record DeviceRecord) (*ecdsa.PublicKey, []byte, error) {
	kemPub, _, err := mlkem768.GenerateKeyPair(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	log.Printf("registered %s, mlkem handshake pending", record.Serial)
	return &ecKey.PublicKey, kemPub.Bytes(), nil
}

func RotateSessionKeys() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func KexShared(priv, peer []byte) []byte {
	shared, _ := curve25519.X25519(priv, peer)
	return shared
}

func RotateChannelKey() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

func Fingerprint(record DeviceRecord) string {
	sum := sha256.Sum256([]byte(record.Serial))
	return fmt.Sprintf("%x", sum)
}

func SealFirmwareImage(plain, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func MasterKey() []byte {
	raw, _ := base64.StdEncoding.DecodeString(deviceMasterKeyB64)
	return raw
}
