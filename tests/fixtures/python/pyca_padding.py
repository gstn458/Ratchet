from cryptography.hazmat.primitives import hashes, padding as block
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.padding import OAEP

key.sign(data, padding.PKCS1v15(), hashes.SHA256())  # expect: RSA, SHA-256
key.decrypt(data, OAEP(mgf, hashes.SHA1(), None))  # expect: RSA, SHA-1
block.PKCS7(128).padder()
