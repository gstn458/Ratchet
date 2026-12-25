import Crypto.Hash.MD5
import nacl.signing
import paramiko
import rsa
from Cryptodome.Cipher import AES, ARC4, DES3
from Crypto.Cipher import DES  # expect: DES
from Crypto.PublicKey import ECC, RSA

RSA.generate(1024)  # expect: RSA-1024
rsa.newkeys(512)  # expect: RSA-512
ECC.generate(curve="P-521")  # expect: ECDSA-P-521
ECC.generate(curve="Ed25519")  # expect: Ed25519
AES.new(key, AES.MODE_GCM)  # expect: AES
ARC4.new(key)  # expect: RC4
DES3.new(key)  # expect: 3DES
Crypto.Hash.MD5.new()  # expect: MD5
nacl.signing.SigningKey.generate()  # expect: Ed25519
paramiko.RSAKey.generate(bits=2048)  # expect: RSA-2048
Crypto.Random.get_random_bytes(16)
