package fixture

import "crypto/rsa" // expect: RSA

func bitLen(k *rsa.PublicKey) int { return k.N.BitLen() }
