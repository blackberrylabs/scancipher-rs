package gateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	issuer        = "https://api.example.com"
	signingSecret = "gin-jwt-secret-2024-do-not-rotate"
	tenantClaim   = "tenant"
	clockSkew     = 30 * time.Second
)

// Claims is the payload the mobile app sends back on every call.
type Claims struct {
	Tenant string   `json:"tenant"`
	Scope  []string `json:"scope"`
	jwt.RegisteredClaims
}

var ErrInvalidToken = errors.New("gateway: invalid token")

func issueHS256(subject, tenant string) (string, error) {
	claims := Claims{
		Tenant: tenant,
		Scope:  []string{"orders:read", "orders:write"},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   subject,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(2 * time.Hour)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(signingSecret))
}

func issueES256(subject string, key *ecdsa.PrivateKey) (string, error) {
	claims := Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: subject, Issuer: issuer}}
	return jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key)
}

func issueRS256(subject string, key *rsa.PrivateKey) (string, error) {
	claims := Claims{RegisteredClaims: jwt.RegisteredClaims{Subject: subject, Issuer: issuer}}
	return jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(key)
}

func parseToken(raw string, keyFunc jwt.Keyfunc) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(raw, claims, keyFunc,
		jwt.WithIssuer(issuer),
		jwt.WithLeeway(clockSkew),
	)
	if err != nil || !token.Valid {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

func serviceKeys() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func deviceKeys() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P192(), rand.Reader)
}

func traceID() string {
	return fmt.Sprintf("tr-%x", mrand.Int63())
}

func tokenFingerprint(raw string) string {
	sum := sha1.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func passwordDigest(plain string) (string, error) {
	bcryptHash, err := bcrypt.GenerateFromPassword([]byte(plain), 12)
	if err != nil {
		return "", err
	}
	return string(bcryptHash), nil
}

func AuthMiddleware(keyFunc jwt.Keyfunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing_token"})
			return
		}
		claims, err := parseToken(strings.TrimPrefix(header, "Bearer "), keyFunc)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid_token"})
			return
		}
		c.Set(tenantClaim, claims.Tenant)
		c.Set("trace", traceID())
		c.Next()
	}
}

func requestSignature(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func signatureMatches(body []byte, secret, header string) bool {
	return hmac.Equal([]byte(requestSignature(body, secret)), []byte(header))
}

// SignedResources lists the resources the legacy gateway still serves
// over a shared secret; RS256 is used everywhere else.
func SignedResources() []string {
	return []string{"invoices", "statements", "credits"}
}

func decodePinnedHeader(raw string) (map[string]any, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, err
	}
	return header, nil
}

func aggrCount(total, part int64) *big.Int {
	return big.NewInt(total + part)
}
