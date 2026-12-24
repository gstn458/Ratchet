package fixture

import (
	"crypto/aes"
	"crypto/des"
	"crypto/dsa" // expect: DSA
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"math/big"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/curve25519"
)

// rsa.GenerateKey(rand.Reader, 2048) in a comment is not a finding.
/* neither is md5.New() here */

func use() {
	stdrsa.GenerateKey(rand.Reader, 2048) // expect: RSA-2048
	stdrsa.SignPKCS1v15(nil, k, h, d)     // expect: RSA
	stdrsa.GenerateKey( // expect: RSA-4096
		rand.Reader,
		4096,
	)
	ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // expect: ECDSA-P-384
	ecdh.X25519().GenerateKey(rand.Reader)          // expect: X25519
	ecdh.P256().GenerateKey(rand.Reader)            // expect: ECDH-P-256
	curve25519.X25519(a, b)                         // expect: X25519
	des.NewCipher(k)                                // expect: DES
	des.NewTripleDESCipher(k)                       // expect: 3DES
	aes.NewCipher(k)                                // expect: AES
	md5.Sum(nil)                                    // expect: MD5
	sha256.Sum256(nil)                              // expect: SHA-256
	hmac.New(sha1.New, k)                           // expect: HMAC-SHA-1
	mlkem.GenerateKey768()                          // expect: ML-KEM-768
	jwt.New(jwt.SigningMethodRS256)                 // expect: RSA
	jwt.GetSigningMethod("ES256")                   // expect: ECDSA-P-256
	new(big.Int).Exp(g, x, p)                       // expect: UNRESOLVED
	new(big.Int).Exp(g, x, nil)
	fmt.Println("call md5.New() and import crypto/rc4")
	fmt.Println(`rsa.GenerateKey(rand.Reader, 1024)`)
	other.md5.New()
}

var cfg = &tls.Config{
	MinVersion:       tls.VersionTLS10,                         // expect: TLSv1.0
	CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // expect: X25519, ECDH-P-256
	CipherSuites: []uint16{
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,             // expect: RSA, 3DES
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, // expect: ECDH, ECDSA, AES-256
	},
}
