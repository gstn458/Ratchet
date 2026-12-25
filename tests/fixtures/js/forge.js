const forge = require('node-forge');
forge.des.createEncryptionCipher(key); // expect: DES
forge.rc2.createDecryptionCipher(key, 40); // expect: RC2
forge.cipher.createDecipher('AES-CBC', key); // expect: AES
forge.cipher.createCipher('3DES-CBC', key); // expect: 3DES
forge.util.createBuffer(key);
const name = 'forge.des.createEncryptionCipher';
