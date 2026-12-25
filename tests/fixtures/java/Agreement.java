import javax.crypto.KeyAgreement;
import org.bouncycastle.crypto.engines.RSAEngine;

class Agreement {
    void use() throws Exception {
        KeyPairGenerator.getInstance("EC"); // expect: ECDH
        KeyAgreement.getInstance("ECDH"); // expect: ECDH
        KeyAgreement.getInstance("DH"); // expect: DH
        KeyAgreement.getInstance("X25519"); // expect: X25519
        new RSAEngine(); // expect: RSA
        new MD5Digest(); // expect: MD5
    }
}
