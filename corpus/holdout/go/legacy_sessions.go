// Package sessions keeps the guest-session format of the 2014 API.
package sessions

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"encoding/hex"
)

var legacyKey = []byte("s3cr3t-legacy-key")
var wireBuf = make([]byte, 1024)

// Checksum is the legacy request integrity hash.
func Checksum(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// Scramble re-applies the old RC4 obfuscation to a buffer.
func Scramble(buf []byte) {
	cipher, err := rc4.NewCipher(legacyKey)
	if err != nil {
		return
	}
	cipher.XORKeyStream(buf, buf)
}

// VaultDecrypt opens blobs written by the pre-2017 backup tool.
func VaultDecrypt(blob []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(legacyKey)
	if err != nil {
		return nil, err
	}
	dst := make([]byte, len(blob))
	block.Decrypt(dst, blob)
	return dst, nil
}
