package passkeys

import "github.com/go-webauthn/webauthn/protocol/webauthncose"

var offered = []webauthncose.COSEAlgorithmIdentifier{
	webauthncose.AlgES256, // expect: ECDSA-P-256
	webauthncose.AlgRS256, // expect: RSA
	webauthncose.AlgEdDSA, // expect: Ed25519
}
