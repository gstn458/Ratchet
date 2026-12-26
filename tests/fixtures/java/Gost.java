import org.bouncycastle.crypto.engines.*;
class Gost {
    void f() throws Exception {
        Cipher.getInstance("GOST28147"); // expect: Magma
        MessageDigest.getInstance("GOST3411-2012-256"); // expect: Streebog-256
        MessageDigest.getInstance("SHA-512/256"); // expect: SHA-512/256
        Signature.getInstance("SHA512/256withRSA"); // expect: RSA, SHA-512/256
        new GOST3412_2015Engine(); // expect: Kuznyechik
        new ARIAEngine(); // expect: ARIA
        String s = "TLS_RSA_WITH_ARIA_128_GCM_SHA256"; // expect: RSA, ARIA-128
        Cipher.getInstance("SEED/CBC/PKCS5Padding"); // expect: SEED
        seedRandom("seedling");
    }
}
