use rsa::{RsaPrivateKey, pkcs1v15::{Pkcs1v15Sign, SigningKey as RsaSigner}};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256, Sha512};
use sha1::Sha1;
use hmac::{Hmac, Mac};
use aes_gcm::{Aes256Gcm, KeyInit};
use ring::{digest, signature};
use x25519_dalek::PublicKey; // expect: X25519
// RsaPrivateKey::new(&mut rng, 1024) in a comment
type HmacSha1 = Hmac<Sha1>; // expect: HMAC-SHA-1

fn run<'a>(name: &'a str, c: char) -> bool {
    let quote = '"';
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap(); // expect: RSA-2048
    let signer = RsaSigner::<Sha256>::new(key); // expect: RSA
    let ec = SigningKey::random(&mut rng); // expect: ECDSA-P-256
    let h = Sha256::digest(b"RsaPrivateKey::new("); // expect: SHA-256
    let h = Sha512::new(); // expect: SHA-512
    let c = Aes256Gcm::new(&k); // expect: AES-256
    let d = digest::digest(&digest::SHA256, b"x"); // expect: SHA-256
    let v = signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, k); // expect: RSA
    let m = md5::compute(b"x"); // expect: MD5
    let kem = ml_kem::MlKem768::generate(&mut rng); // expect: ML-KEM-768
    let y = base.modpow(&e, &n); // expect: UNRESOLVED
    other::Sha256::digest(b"x");
    c == '\'' || c == quote
}
