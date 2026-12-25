import CryptoKit
struct Demo {
    // Insecure.MD5.hash(data: d) in a comment
    func run() {
        let a = Insecure.MD5.hash(data: d) // expect: MD5
        let b = SHA256.hash(data: d) // expect: SHA-256
        let c = P256.Signing.PrivateKey() // expect: ECDSA-P-256
        let e = Curve25519.KeyAgreement.PrivateKey() // expect: X25519
        let f = HMAC<SHA256>.authenticationCode(for: d, using: k) // expect: HMAC-SHA-256
        let g = try AES.GCM.seal(d, using: k) // expect: AES
        let h = [kSecAttrKeyType: kSecAttrKeyTypeRSA] // expect: RSA
        let i = "SHA256.hash(data: d)"
        let j: P256.Signing.PublicKey? = nil
    }
}
