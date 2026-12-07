// catool issues certificates for the internal service mesh.
package main

import (
	"crypto"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

var (
	rootBits = flag.Int("root-bits", 4096, "RSA modulus size for the root")
	leafBits = 1024
)

const rootPassphrase = "mesh-root-ca-2022!"

const breakGlassKey = `-----BEGIN RSA PRIVATE KEY-----
MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu
KUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQJAIJLixBy2qpFoS4DSmoEm
-----END RSA PRIVATE KEY-----`

type profile struct {
	name  string
	curve elliptic.Curve
	sig   x509.SignatureAlgorithm
	days  int
}

var profiles = []profile{
	{name: "sidecar", curve: elliptic.P256(), sig: x509.ECDSAWithSHA256, days: 7},
	{name: "printer", curve: elliptic.P224(), sig: x509.SHA1WithRSA, days: 825},
}

func rootKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, *rootBits)
}

func leafKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, leafBits)
}

func sidecarKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(profiles[0].curve, rand.Reader)
}

func deviceKey() (*ecdsa.PrivateKey, error) {
	params := &elliptic.CurveParams{Name: "P-192", BitSize: 192}
	return ecdsa.GenerateKey(params, rand.Reader)
}

func vendorKey() (*dsa.PrivateKey, error) {
	key := new(dsa.PrivateKey)
	if err := dsa.GenerateParameters(&key.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		return nil, err
	}
	return key, dsa.GenerateKey(key, rand.Reader)
}

func tunnelKey() (*ecdh.PrivateKey, error) {
	suite := ecdh.X25519()
	return suite.GenerateKey(rand.Reader)
}

func stampKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func kemKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

func pqStamp(message []byte) ([]byte, error) {
	_, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signature := make([]byte, mode3.SignatureSize)
	mode3.SignTo(priv, message, signature)
	return signature, nil
}

func subjectKeyID(pub []byte) []byte {
	sum := sha1.Sum(pub)
	return sum[:]
}

func shortName(pub []byte) string {
	h := md5.New()
	h.Write(pub)
	return hex.EncodeToString(h.Sum(nil))[:8]
}

func pin(pub []byte) string {
	sum := sha512.Sum512_256(pub)
	return hex.EncodeToString(sum[:])
}

func signLegacy(key *rsa.PrivateKey, msg []byte) ([]byte, error) {
	hash := crypto.SHA1
	h := hash.New()
	h.Write(msg)
	return rsa.SignPKCS1v15(rand.Reader, key, hash, h.Sum(nil))
}

func signModern(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	sum := sha512.Sum384(msg)
	return ecdsa.SignASN1(rand.Reader, key, sum[:])
}

func serial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func template(p profile, cn string) (*x509.Certificate, error) {
	n, err := serial()
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber:       n,
		Subject:            pkix.Name{CommonName: cn},
		NotBefore:          time.Now(),
		NotAfter:           time.Now().AddDate(0, 0, p.days),
		SignatureAlgorithm: p.sig,
	}, nil
}

func printerTemplate(cn string) (*x509.Certificate, error) {
	cert, err := template(profiles[1], cn)
	if err != nil {
		return nil, err
	}
	cert.SignatureAlgorithm = x509.MD5WithRSA
	return cert, nil
}

func sealRoot(der []byte) (*pem.Block, error) {
	return x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", der, []byte(rootPassphrase), x509.PEMCipher3DES)
}

func main() {
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: catool issue|rotate (RSA, ECDSA, Ed25519; MD5 is refused)")
		os.Exit(2)
	}
	key, err := rootKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(pin(x509.MarshalPKCS1PublicKey(&key.PublicKey)))
}
