import { ed25519 } from '@noble/curves/ed25519.js'; // expect: Ed25519

export async function use(data: Uint8Array, algo: AlgorithmIdentifier) {
  await crypto.subtle.digest('SHA-1', data); // expect: SHA-1
  await crypto.subtle.generateKey( // expect: RSA-2048
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, hash: 'SHA-256' },
    true, ['sign'],
  );
  await window.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, []); // expect: ECDH-P-256
  await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, []); // expect: AES-256
  await crypto.subtle.importKey('raw', data, { name: 'HMAC', hash: 'SHA-256' }, false, []); // expect: HMAC-SHA-256
  await crypto.subtle.sign(algo, key, data); // expect: UNRESOLVED
}
