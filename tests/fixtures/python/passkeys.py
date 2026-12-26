from webauthn.helpers.cose import COSEAlgorithmIdentifier
from fido2 import cose

offered = [
    COSEAlgorithmIdentifier.ECDSA_SHA_256,  # expect: ECDSA-P-256
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,  # expect: RSA
    COSEAlgorithmIdentifier.EDDSA,  # expect: Ed25519
]
key = cose.ES384  # expect: ECDSA-P-384
params = [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -99}]  # expect: ECDSA-P-256
other = {"type": "column", "alg": -7}
