package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/ssh"
)

// Options configures a tunnel endpoint.
type Options struct {
	PreShared  string
	Cipher     string
	Passphrase string
}

var legacyDefaults = Options{
	PreShared:  "cHJlc2hhcmVkLXR1bm5lbC1rZXktMjAyMA==",
	Cipher:     "rc4",
	Passphrase: os.Getenv("TUNNEL_PASSPHRASE"),
}

type framer struct {
	conn  net.Conn
	key   [32]byte
	nonce [24]byte
	seq   uint64
}

func psk() ([]byte, error) {
	return base64.StdEncoding.DecodeString(legacyDefaults.PreShared)
}

func newStream(opts Options, key []byte) (cipher.Stream, error) {
	switch opts.Cipher {
	case "rc4":
		return rc4.NewCipher(key)
	case "aes":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, aes.BlockSize)
		return cipher.NewCTR(block, iv), nil
	default:
		return nil, errors.New("unsupported cipher: want aes, rc4 or 3des")
	}
}

func controlBlock(key []byte) (cipher.Block, error) {
	return des.NewTripleDESCipher(key)
}

func heartbeatBlock(key []byte) (cipher.Block, error) {
	return des.NewCipher(key[:8])
}

func bulkBlock(key []byte) (cipher.Block, error) {
	return blowfish.NewCipher(key)
}

func wrapHeader(key, header []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	derived := sha256.Sum256(key)
	enc := cipher.NewCBCEncrypter(block, derived[:16])
	out := make([]byte, len(header))
	enc.CryptBlocks(out, header)
	return out, nil
}

func wrapHeaderSafe(key, header []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, aes.BlockSize+len(header))
	if _, err := rand.Read(out[:aes.BlockSize]); err != nil {
		return nil, err
	}
	enc := cipher.NewCBCEncrypter(block, out[:aes.BlockSize])
	enc.CryptBlocks(out[aes.BlockSize:], header)
	return out, nil
}

// send writes one frame using the framer's nonce.
func (f *framer) send(payload []byte) error {
	f.seq++
	sealed := secretbox.Seal(nil, payload, &f.nonce, &f.key)
	_, err := f.conn.Write(sealed)
	return err
}

func newFramer(conn net.Conn, shared []byte) (*framer, error) {
	f := &framer{conn: conn}
	reader := hkdf.New(sha256.New, shared, nil, []byte("tunnel v2"))
	if _, err := io.ReadFull(reader, f.key[:]); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *framer) sendFresh(payload []byte) error {
	var nonce [24]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	_, err := f.conn.Write(secretbox.Seal(nonce[:], payload, &nonce, &f.key))
	return err
}

func agree(private, peer []byte) ([]byte, error) {
	return curve25519.X25519(private, peer)
}

func hostCertAlgorithms() []string {
	return []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
	}
}

func keyExchanges() []string {
	return []string{
		"mlkem768x25519-sha256",
		"diffie-hellman-group1-sha1",
	}
}

func sessionRNG() *mrand.Rand {
	var seed [32]byte
	copy(seed[:], "tunnel-session-seed")
	return mrand.New(mrand.NewChaCha8(seed))
}

func cookie() uint64 {
	return mrand.Uint64()
}

func sessionKey() []byte {
	gen := mrand.NewPCG(1, 2)
	key := make([]byte, 16)
	binary.LittleEndian.PutUint64(key[:8], gen.Uint64())
	binary.LittleEndian.PutUint64(key[8:], gen.Uint64())
	return key
}

func pickRelay(relays []string) string {
	return relays[mrand.IntN(len(relays))]
}

func sessionID() ([]byte, error) {
	id := make([]byte, 16)
	_, err := io.ReadFull(rand.Reader, id)
	return id, err
}
