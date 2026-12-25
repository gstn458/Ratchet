using System.Security.Cryptography;
class Demo {
    // RSA.Create(1024) in a comment
    string path = @"C:\keys\"; string s = "MD5.Create()";
    void Run() {
        using var rsa = RSA.Create(2048);                                   // expect: RSA-2048
        var old = new RSACryptoServiceProvider(1024);                       // expect: RSA-1024
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);          // expect: ECDSA-P-256
        using var dh = ECDiffieHellman.Create();                            // expect: ECDH
        var h = SHA256.HashData(data);                                      // expect: SHA-256
        using var md5 = MD5.Create();                                       // expect: MD5
        var m = new HMACSHA256(key);                                        // expect: HMAC-SHA-256
        var a = new AesGcm(key, 16);                                        // expect: AES
        var d = new TripleDESCryptoServiceProvider();                       // expect: 3DES
        rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pss); // expect: SHA-1
        options.EnabledSslProtocols = SslProtocols.Tls11 | SslProtocols.Tls12; // expect: TLSv1.1
        var c = new SigningCredentials(k, SecurityAlgorithms.RsaSha256);    // expect: RSA
        var x = HashAlgorithm.Create(name);                                 // expect: UNRESOLVED
        var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);               // expect: ML-KEM-768
        BigInteger.ModPow(g, x, p);                                         // expect: UNRESOLVED
        factory.DES(1); My.RSA.Create(2);
    }
}
