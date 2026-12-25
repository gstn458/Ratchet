package main

import "crypto/rsa"

const (
	keySize = 3072
	other   = 1
)

func f() {
	rsa.GenerateKey(r, keySize) // expect: RSA-3072
	size := 2048
	rsa.GenerateKey(r, size) // expect: RSA
}
