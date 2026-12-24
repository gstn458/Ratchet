const crypto = require('node:crypto');
const { createHash, generateKeyPairSync } = require('crypto');
const NodeRSA = require('node-rsa');
const EC = require('elliptic').ec;
const md5 = require('md5'); // expect: MD5

const WEAK = 'sha1';
const pattern = /["'`]/; // a quote in a regex must not hide the next line
crypto.createHash('md5').update('x'); // expect: MD5
createHash(WEAK); // expect: SHA-1
createHash(chosen); // expect: UNRESOLVED
crypto.createHash(`sha256`); // expect: SHA-256
crypto.createHmac('sha1', key); // expect: HMAC-SHA-1
crypto.createSign('RSA-SHA256'); // expect: RSA, SHA-256
crypto.createSign('SHA256'); // expect: UNRESOLVED, SHA-256
crypto.createCipheriv('aes-256-gcm', key, iv); // expect: AES-256
crypto.createCipheriv('des-ede3-cbc', key, iv); // expect: 3DES
generateKeyPairSync('rsa', { // expect: RSA-2048
  modulusLength: 2048,
});
crypto.generateKeyPair('ec', { namedCurve: 'secp384r1' }, cb); // expect: ECDSA-P-384
crypto.generateKeyPairSync('ed25519'); // expect: Ed25519
crypto.generateKeyPairSync('ml-kem-768'); // expect: ML-KEM-768
crypto.createECDH('prime256v1'); // expect: ECDH-P-256
crypto.createDiffieHellman(2048); // expect: DH-2048
crypto.publicEncrypt(pub, buf); // expect: RSA
new NodeRSA({ b: 1024 }); // expect: RSA-1024
new EC('secp256k1'); // expect: ECDSA-secp256k1
CryptoJS.TripleDES.encrypt(a, b); // expect: 3DES
jwt.sign(claims, key, { algorithm: 'RS256' }); // expect: RSA
tls.createServer({ minVersion: 'TLSv1.1' }); // expect: TLSv1.1
tls.createServer({ minVersion: 'TLSv1.2' });
console.log("crypto.createHash('md5')");
// crypto.createHash('md5')
