#!/bin/bash
# openssl genrsa 1024
BITS=3072
openssl genrsa -out key.pem 2048                       # expect: RSA-2048
openssl genrsa -aes256 -out key.pem "$BITS"            # expect: RSA-3072, AES-256
openssl req -x509 -sha256 -newkey rsa:4096 -out c.pem  # expect: RSA-4096, SHA-256
if openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out k; then # expect: ECDSA-P-384
  openssl genpkey -algorithm ML-DSA-65 -out k          # expect: ML-DSA-65
fi
sudo openssl dhparam -out dh.pem 2048                  # expect: DH-2048
openssl ecparam -name prime256v1 -genkey -out k        # expect: ECDSA-P-256
sum=$(openssl dgst -sha1 file)                         # expect: SHA-1
openssl dgst -sha256 -hmac "$KEY" file                 # expect: HMAC-SHA-256
openssl enc -aes-128-cbc -in a -out b                  # expect: AES-128
openssl md5 file                                       # expect: MD5
ssh-keygen -t rsa -b 4096 -f id -N ''                  # expect: RSA-4096
ssh-keygen -t ed25519 -f id                            # expect: Ed25519
ssh-keygen -R example.com
keytool -genkeypair -keyalg EC -groupname secp384r1 -sigalg SHA1withECDSA # expect: ECDSA-P-384, SHA-1
cat f | md5sum                                         # expect: MD5
shasum -a 256 f                                        # expect: SHA-256
echo "run openssl genrsa 1024 yourself"
apt-get install openssl
openssl version; openssl x509 -in c.pem -noout
my-openssl genrsa 1024
