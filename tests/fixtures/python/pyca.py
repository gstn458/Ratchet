"""Docstrings that mention RS256, hashlib.md5() or RSA are not findings."""
import hashlib
import hmac
import ssl
from hashlib import sha1
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import hmac as chmac
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, mldsa, mlkem, rsa
from cryptography.hazmat.primitives.asymmetric import x448  # expect: X448
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Signer
from cryptography.hazmat.decrepit.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .rsa import helper
from . import ecdsa

SIZE = 3072
WEAK = "sha1"

rsa.generate_private_key(public_exponent=65537, key_size=2048)  # expect: RSA-2048
rsa.generate_private_key(65537, 4096)  # expect: RSA-4096
rsa.generate_private_key(65537, SIZE)  # expect: RSA-3072
ec.generate_private_key(ec.SECP384R1())  # expect: ECDSA-P-384
key.sign(data, ec.ECDSA(hashes.SHA256()))  # expect: ECDSA, SHA-256
dh.generate_parameters(generator=2, key_size=2048)  # expect: DH-2048
dsa.generate_private_key(2048)  # expect: DSA-2048
Signer.generate()  # expect: Ed25519
mlkem.MLKEM768PrivateKey.generate()  # expect: ML-KEM-768
mldsa.MLDSA65PrivateKey.generate()  # expect: ML-DSA-65
algorithms.TripleDES(key)  # expect: 3DES
algorithms.ARC4(key)  # expect: RC4
AESGCM.generate_key(bit_length=256)  # expect: AES-256

hashlib.md5(b"")  # expect: MD5
hashlib.sha256(b"")  # expect: SHA-256
hashlib.sha3_256(b"")  # expect: SHA-3-256
hashlib.new("SHA-1")  # expect: SHA-1
hashlib.new(WEAK)  # expect: SHA-1
hashlib.new(chosen)  # expect: UNRESOLVED
hashlib.new("whirlpool")  # expect: UNRESOLVED
TABLE = {"a": sha1}  # expect: SHA-1

# HMAC-SHA-1 is not broken by SHA-1 collisions, so it must not be reported as SHA-1.
hmac.new(key, msg, sha1)  # expect: HMAC-SHA-1
hmac.new(key, msg, digestmod="sha256")  # expect: HMAC-SHA-256
hmac.new(key, msg, hashlib.sha512)  # expect: HMAC-SHA-512
chmac.HMAC(key, hashes.SHA1())  # expect: HMAC-SHA-1
hashlib.pbkdf2_hmac("sha1", pw, salt, 1)  # expect: HMAC-SHA-1

pow(g, x, p)  # expect: UNRESOLVED
pow(2, 29)
pow(2, x, 7)

ssl.SSLContext(ssl.PROTOCOL_TLSv1)  # expect: TLSv1.0
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
jwt.encode(claims, key, algorithm="RS256")  # expect: RSA
jwt.encode(claims, key, algorithm="ES256")  # expect: ECDSA-P-256

# Unrelated methods that happen to share a name.
record.md5()
factory.new("md5")
helper.generate(2048)
ecdsa.generate(2048)
