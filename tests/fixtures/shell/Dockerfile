FROM debian
ARG BITS=2048
RUN apt-get install -y openssl && openssl genrsa -out /k $BITS # expect: RSA-2048
RUN certbot --key-type ecdsa --elliptic-curve secp384r1 # expect: ECDSA-P-384
