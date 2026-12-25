class National {
    private static final int BITS = 4096;
    void f() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); // expect: RSA-4096
        g.initialize(BITS);
        Signature.getInstance("SM3withSM2"); // expect: SM2, SM3
        Signature.getInstance("ECGOST3410-2012-256"); // expect: UNRESOLVED
        Signature.getInstance("ECGOST3410-2012"); // expect: GOST-34.10
        Signature.getInstance("LMS"); // expect: LMS
        Signature.getInstance("XMSSMT"); // expect: XMSS
        Cipher.getInstance("SM4/CBC/PKCS5Padding"); // expect: SM4
        Cipher.getInstance("CAST5"); // expect: CAST5
        Cipher.getInstance("IDEA/CBC/NoPadding"); // expect: IDEA
        MessageDigest.getInstance("SM3"); // expect: SM3
    }
}
