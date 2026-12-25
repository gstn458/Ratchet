package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"

	"golang.org/x/crypto/curve25519"
	"example.com/other/x509util"
)

func sign() {
	key.Sign(r, digest, crypto.SHA1) // expect: SHA-1
	var h crypto.Hash
	t.SignatureAlgorithm = x509.SHA1WithRSA      // expect: RSA, SHA-1
	t.SignatureAlgorithm = x509.SHA256WithRSAPSS // expect: RSA, SHA-256
	t.SignatureAlgorithm = x509.ECDSAWithSHA384  // expect: ECDSA, SHA-384
	t.SignatureAlgorithm = x509.PureEd25519      // expect: Ed25519
	t.SignatureAlgorithm = x509util.SHA1WithRSA
	k, _ := ecdsa.GenerateKey(elliptic.P256(), r) // expect: ECDSA-P-256
}

func agree() {
	k, _ := ecdsa.GenerateKey(curve, r)         // expect: ECDH
	p := elliptic.Marshal(curve, k.X, k.Y)      // expect: ECDH
	s, _ := curve.ScalarMult(x, y, k.D.Bytes()) // expect: ECDH
	z, _ := priv.ECDH(pub)                      // expect: ECDH
	e, _ := k.ECDH()
	curve25519.ScalarMult(a, b, c) // expect: X25519
	ecdh.P384()                    // expect: ECDH-P-384
}

func parse(b []byte) {
	x, y := elliptic.Unmarshal(curve, b) // expect: ECDSA
}
