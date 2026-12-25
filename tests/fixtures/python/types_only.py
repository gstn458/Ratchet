from cryptography.hazmat.primitives.asymmetric import rsa  # expect: RSA


def check(key: rsa.RSAPublicKey) -> bool:
    return isinstance(key, rsa.RSAPublicKey)
