const crypto = require('crypto');
crypto.sign('sha256', data, { key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }); // expect: RSA, SHA-256
crypto.verify('RSA-SHA1', data, key, sig); // expect: RSA, SHA-1
crypto.sign('sha512', data, key); // expect: UNRESOLVED, SHA-512
crypto.sign(payload);
