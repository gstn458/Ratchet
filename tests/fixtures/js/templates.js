const crypto = require('crypto');
const alg = 'sha1';
const key = `v1:${crypto.createHash('md5').update(`${a}:{b}`).digest('hex')}:end`; // expect: MD5
const text = `call crypto.createHash('md5') yourself ${name}`;
const plain = `crypto.createHash('md5')`;
crypto.createHash(`sha256`); // expect: SHA-256
crypto.createHash(`${alg}-x`); // expect: UNRESOLVED
crypto.createHash('sha512'); // expect: SHA-512
