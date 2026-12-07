// Package licensing verifies the offline license files the on-prem
// appliances accept. The legacy formats stay readable because a few
// 2016 installs never re-issued their keys.
package licensing

import (
	"crypto/des"
	"crypto/md5"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// LegacyChecksum is the v1 license file checksum.
func LegacyChecksum(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// LegacyTicketDigest covered the 2018 support-ticket bundles.
func LegacyTicketDigest(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// ManifestChecksum is the current manifest digest.
func ManifestChecksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// LegacyStreamDecrypt unwraps the 2015 streamed license bodies.
func LegacyStreamDecrypt(blob, key []byte) ([]byte, error) {
	cipher, err := rc4.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(blob))
	cipher.XORKeyStream(out, blob)
	return out, nil
}

// LegacyBlockDecrypt unwraps the 2013 block license bodies.
func LegacyBlockDecrypt(blob, key []byte) ([]byte, error) {
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(blob)%des.BlockSize != 0 {
		return nil, errors.New("blob is not a multiple of the DES block size")
	}
	out := make([]byte, len(blob))
	for off := 0; off < len(blob); off += des.BlockSize {
		block.Decrypt(out[off:off+des.BlockSize], blob[off:off+des.BlockSize])
	}
	return out, nil
}

// LegacyTripleDecrypt unwraps the 2019 settlement bundles.
func LegacyTripleDecrypt(blob, key []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(blob))
	block.Decrypt(out, blob)
	return out, nil
}
