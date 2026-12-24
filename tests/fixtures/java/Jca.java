import java.security.*;
import javax.crypto.*;
import org.apache.commons.codec.digest.DigestUtils;

// MessageDigest.getInstance("MD5") in a comment is not a finding.
class Jca {
    private static final String DIGEST = "SHA-1";

    void use(String chosen) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: RSA-2048
        kpg.initialize(2048);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC", "BC"); // expect: ECDSA-P-256
        ec.initialize(new ECGenParameterSpec("secp256r1"));
        Signature.getInstance("SHA256withECDSA"); // expect: ECDSA, SHA-256
        Signature.getInstance("SHA1withRSA"); // expect: RSA, SHA-1
        Signature.getInstance("Ed25519"); // expect: Ed25519
        Signature.getInstance("ML-DSA-65"); // expect: ML-DSA-65
        KEM.getInstance("ML-KEM"); // expect: ML-KEM
        Cipher.getInstance("RSA/ECB/PKCS1Padding"); // expect: RSA
        Cipher.getInstance("AES/GCM/NoPadding"); // expect: AES
        Cipher.getInstance("AES_256/GCM/NoPadding"); // expect: AES-256
        Cipher.getInstance("DESede/CBC/PKCS5Padding"); // expect: 3DES
        Cipher.getInstance("DES"); // expect: DES
        SecretKeyFactory.getInstance("PBEWithMD5AndDES"); // expect: MD5, DES
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // expect: HMAC-SHA-1
        MessageDigest.getInstance("MD5"); // expect: MD5
        MessageDigest.getInstance(DIGEST); // expect: SHA-1
        MessageDigest.getInstance(chosen); // expect: UNRESOLVED
        MessageDigest.getInstance("SHA3-256"); // expect: SHA-3-256
        Mac.getInstance("HmacSHA256"); // expect: HMAC-SHA-256
        KeyGenerator aes = KeyGenerator.getInstance("AES"); // expect: AES-128
        aes.init(128);
        SSLContext.getInstance("TLSv1"); // expect: TLSv1.0
        SSLContext.getInstance("TLS");
        socket.setEnabledProtocols(new String[] {"TLSv1.1", "TLSv1.2"}); // expect: TLSv1.1
        DigestUtils.md5Hex(data); // expect: MD5
        Algorithm.RSA256(pub, priv); // expect: RSA
        Jwts.builder().signWith(SignatureAlgorithm.ES384, key); // expect: ECDSA-P-384
        base.modPow(x, p); // expect: UNRESOLVED
        Calendar.getInstance("RSA");
        log.info("uses MessageDigest.getInstance(\"MD5\") internally");
    }
}
