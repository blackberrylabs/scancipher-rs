package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"time"

	"github.com/open-quantum-safe/liboqs-go/oqs"
)

// The controller fleet negotiates a hybrid handshake: KEM for the
// session, AES-GCM for the payload, HMAC-SHA256 for the frame tag.
const (
	kemDefault   = "ML-KEM-768"
	kemLegacy    = "Kyber512"
	sigDefault   = "Dilithium3"
	sigAirgapped = "Falcon-512"
	sigFirmware  = "SPHINCS+-SHA2-128f-simple"
	sessionBytes = 32
)

var boardPSK = []byte{
	0x9f, 0x2a, 0x1c, 0x7d, 0x4b, 0x8e, 0x3f, 0x50,
	0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8,
}

type Session struct {
	Algorithm  string
	Ciphertext []byte
	Secret     []byte
}

func NewSession(peerPublic []byte) (*Session, error) {
	kem := oqs.NewKeyEncapsulation(kemDefault)
	defer kem.Clean()
	if err := kem.Init(nil); err != nil {
		return nil, err
	}
	ciphertext, secret, err := kem.EncapSecret(peerPublic)
	if err != nil {
		return nil, err
	}
	return &Session{Algorithm: kemDefault, Ciphertext: ciphertext, Secret: secret}, nil
}

func NewLegacySession(peerPublic []byte) (*Session, error) {
	kem := oqs.NewKeyEncapsulation(kemLegacy)
	defer kem.Clean()
	if err := kem.Init(nil); err != nil {
		return nil, err
	}
	ciphertext, secret, err := kem.EncapSecret(peerPublic)
	if err != nil {
		return nil, err
	}
	return &Session{Algorithm: kemLegacy, Ciphertext: ciphertext, Secret: secret}, nil
}

func SignDigest(payload []byte) ([]byte, []byte, error) {
	signer := oqs.NewSignature(sigDefault)
	defer signer.Clean()
	if err := signer.Init(nil); err != nil {
		return nil, nil, err
	}
	summary := sha256.Sum256(payload)
	signature, err := signer.Sign(summary[:])
	if err != nil {
		return nil, nil, err
	}
	return signer.GenerateKeyPair(), signature, nil
}

func SignAirgappedFirmware(payload []byte) ([]byte, error) {
	signer := oqs.NewSignature(sigAirgapped)
	defer signer.Clean()
	if err := signer.Init(nil); err != nil {
		return nil, err
	}
	return signer.Sign(payload)
}

func SignFirmwareImage(payload []byte) ([]byte, error) {
	signer := oqs.NewSignature(sigFirmware)
	defer signer.Clean()
	if err := signer.Init(nil); err != nil {
		return nil, err
	}
	return signer.Sign(payload)
}

func FallbackKeys() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

func SealFrame(key, frame []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, frame, nil), nil
}

func FrameTag(frame []byte) string {
	mac := hmac.New(sha256.New, boardPSK)
	mac.Write(frame)
	return "hmac-sha256=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func BoardNonce() string {
	buf := make([]byte, 16)
	mrand.Read(buf)
	return hex.EncodeToString(buf)
}

func BootTicket() string {
	buf := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return ""
	}
	return fmt.Sprintf("%s-%d", hex.EncodeToString(buf), time.Now().Unix())
}

var ErrNoKem = errors.New("pqc: kem unavailable on this build")
