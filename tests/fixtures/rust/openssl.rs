use openssl::{hash::MessageDigest, nid::Nid, rsa::Rsa, symm::Cipher};
use openssl::ec::EcKey;
use jsonwebtoken::Algorithm;
fn run() {
    let rsa = Rsa::generate(3072).unwrap(); // expect: RSA-3072
    let c = Nid::SECP384R1; // expect: ECDSA-P-384
    let k = EcKey::generate(&g); // expect: ECDSA
    let d = MessageDigest::sha1(); // expect: SHA-1
    let s = Cipher::aes_128_cbc(); // expect: AES-128
    let a = Algorithm::PS256; // expect: RSA
    let t = r#"Rsa::generate(1024) and "quotes" too"#;
}
