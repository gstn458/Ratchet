#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/md5.h>
/* RSA_generate_key_ex(rsa, 1024, e, NULL); in a comment */
int RSA_sign(int type, const unsigned char *m, unsigned int n);
static RSA *RSA_generate_key(int bits, unsigned long e, void *cb, void *arg);
#ifdef LEGACY
#endif
int run(void) {
    const char *help = "call RSA_sign( or EVP_md5() yourself";
    RSA_generate_key_ex(rsa, 2048, e, NULL);                   // expect: RSA-2048
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072);               // expect: RSA-3072
    if (RSA_verify(NID_sha256, m, n, sig, len, rsa) != 1)      // expect: RSA
        return ECDSA_do_verify(m, n, sig, key);                // expect: ECDSA
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); // expect: ECDSA-P-256
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);          // expect: X25519
    ctx = EVP_PKEY_CTX_new_id(id, NULL);                       // expect: UNRESOLVED
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HMAC, NULL);
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)4096); // expect: RSA-4096
    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");        // expect: ML-KEM-768
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);                 // expect: SHA-256
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, iv);   // expect: AES-256
    EVP_EncryptInit_ex(c, EVP_des_ede3_cbc(), NULL, key, iv);  // expect: 3DES
    HMAC(EVP_sha1(), key, klen, data, dlen, out, &olen);       // expect: HMAC-SHA-1
    MD5(data, len, out);                                       // expect: MD5
    const EVP_MD *x = EVP_get_digestbyname(name);              // expect: UNRESOLVED
    x = EVP_MD_fetch(NULL, "SHA3-256", NULL);                  // expect: SHA-3-256
    AES_set_encrypt_key(key, 128, &aes);                       // expect: AES-128
    SSL_CTX_set_min_proto_version(ssl, TLS1_VERSION);          // expect: TLSv1.0
    SSL_CTX_set_min_proto_version(ssl, TLS1_2_VERSION);
    SSL_CTX_set1_groups_list(ssl, "X25519MLKEM768:P-256");     // expect: ML-KEM-768, ECDH-P-256
    BN_mod_exp(r, g, x, p, bn);                                // expect: UNRESOLVED
    obj->MD5(1); obj.RSA_sign(2); my_RSA_sign(3);
    return 0;
}
