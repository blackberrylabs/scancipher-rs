// Systematic crypto API matrix: Go standard library.
package catalog

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/rand"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/cipher"
	"crypto/tripledes"
	"golang.org/x/crypto/blowfish"
	gcm "crypto/cipher"
	mrand "math/rand"
)

func legacyFingerprint(data []byte) [20]byte {
	return sha1.Sum(data)
}
func legacyChecksum(data []byte) [16]byte {
	return md5.Sum(data)
}
func legacyHash() hash.Hash {
	return md5.New()
}
func legacyStream(key []byte) (cipher.Stream, error) {
	return rc4.NewCipher(key)
}
func legacyBlock(key []byte) (cipher.Block, error) {
	return des.NewCipher(key)
}
func checksum(data []byte) [32]byte {
	return sha256.Sum256(data)
}
func exportBundle(key []byte) (cipher.Block, error) {
	return tripledes.NewCipher(key)
}
func legacyArchive(key []byte) (cipher.Block, error) {
	return blowfish.NewCipher(key)
}
func seal(key, plaintext []byte) ([]byte, error) {
	block, _ := gcm.AESGCM(key)
	nonce := make([]byte, 12)
	_, _ = io.ReadFull(cr, nonce)
	return block.Seal(nonce, nonce, plaintext, nil)
}
func legacyKeyPair() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(cr, 1024)
}
func legacyDsaParams() error {
	params := &dsa.Parameters{}
	return dsa.GenerateParameters(params, cr, dsa.L1024N160)
}
func rotateKeys() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(cr, 2048)
}
func manualEcb(block cipher.Block, dst, src []byte) {
	block.Encrypt(dst, src)
}
func fixedNonce() []byte {
	nonce := []byte("0123456789abcdef")
	return nonce
}
func freshNonce(nonce []byte) error {
	_, err := crand.Read(nonce)
	return err
}
func legacyOtp() int {
	return rand.Intn(1000000)
}
func fixtureJitter() int {
	rand.Seed(1337)
	return rand.Intn(1000)
}
func retryJitter() int32 {
	return mrand.Int31n(1000)
}
func freshSalt(salt []byte) {
	_, _ = crand.Read(salt)
}
func legacySign(key *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(cr, key, crypto.SHA256, digest)
}
func ecKeyPair() error {
	curve := elliptic.P256()
	_ = curve
	return nil
}
func ephemeral() (ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(cr)
}
func deviceKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(cr)
}
import "github.com/cloudflare/circl/kem"
func legacyKem() error {
	k := kyber.NewKyber768()
	_ = k
	return nil
}
func logHandshake(addr string) {
	log.Printf("ml-kem handshake with %s", addr)
}
// TODO: replace the sha1 digest in the manifest footer
