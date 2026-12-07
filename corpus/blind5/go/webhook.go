// Package dispatch delivers signed webhooks to merchant endpoints.
package dispatch

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net/http"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	defaultSigningSecret = "whk_live_7Yp2Qm9Rt4Vx8Zb1Nc6Kd3Hf"  // used when a merchant has none
	retryCeiling         = 6
)

var storageKeyHex = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"

// Config holds per-merchant delivery settings.
type Config struct {
	URL       string
	Secret    []byte
	IV        []byte
	TokenAlg  jwt.SigningMethod
}

// DefaultConfig is applied to merchants onboarded before 2021.
func DefaultConfig(url string) Config {
	return Config{
		URL:      url,
		Secret:   []byte(defaultSigningSecret),
		IV:       []byte("0123456789abcdef"),
		TokenAlg: jwt.SigningMethodRS256,
	}
}

func signBody(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func signBodyV1(secret, body []byte) string {
	factory := sha1.New
	mac := hmac.New(factory, secret)
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func deliveryDigest(body []byte) string {
	sum := sha1.Sum(body)
	return hex.EncodeToString(sum[:])
}

func bodyDigest(body []byte) [32]byte {
	return sha256.Sum256(body)
}

func encryptPayload(cfg Config, plaintext []byte) ([]byte, error) {
	key, err := hex.DecodeString(storageKeyHex)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plaintext))
	stream := cipher.NewCTR(block, DefaultConfig(cfg.URL).IV)
	stream.XORKeyStream(out, plaintext)
	return out, nil
}

func encryptIndex(key, data []byte) []byte {
	block, _ := aes.NewCipher(key)
	size := block.BlockSize()
	out := make([]byte, len(data))
	for off := 0; off+size <= len(data); off += size {
		block.Encrypt(out[off:off+size], data[off:off+size])
	}
	return out
}

func sealPayload(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(crand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func sealAudit(key, entry []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	return aead.Seal(nil, nonce, entry, nil), nil
}

func deliveryID() string {
	return fmt.Sprintf("dlv_%016x", rand.Uint64())
}

func endpointToken() string {
	src := rand.New(rand.NewSource(time.Now().UnixNano()))
	buf := make([]byte, 24)
	src.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func merchantSecret() ([]byte, error) {
	buf := make([]byte, 32)
	_, err := crand.Read(buf)
	return buf, err
}

func backoff(attempt int) time.Duration {
	base := time.Second << min(attempt, retryCeiling)
	return base + time.Duration(rand.Intn(500))*time.Millisecond
}

func portalToken(cfg Config, merchant string, key any) (string, error) {
	claims := jwt.MapClaims{"sub": merchant, "exp": time.Now().Add(time.Hour).Unix()}
	token := jwt.NewWithClaims(DefaultConfig(cfg.URL).TokenAlg, claims)
	return token.SignedString(key)
}

func edgeToken(merchant string, key any) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES384, jwt.MapClaims{"sub": merchant})
	return token.SignedString(key)
}

func internalToken(merchant string) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": merchant})
	return token.SignedString([]byte("dispatch-internal-signing-key"))
}

func hashDashboardPassword(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, 3, 64*1024, 4, 32)
}

// Deliver posts one event. SHA-1 headers are only added for legacy merchants.
func Deliver(ctx context.Context, cfg Config, body []byte, legacy bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Delivery", deliveryID())
	req.Header.Set("X-Signature-256", signBody(cfg.Secret, body))
	if legacy {
		req.Header.Set("X-Signature", signBodyV1(cfg.Secret, body))
		req.Header.Set("X-Digest", deliveryDigest(body))
		slog.Warn("legacy HMAC-SHA1 signature attached", "url", cfg.URL)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("delivery failed: %s", resp.Status)
	}
	return nil
}
