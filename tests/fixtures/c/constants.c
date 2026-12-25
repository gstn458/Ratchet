#include <openssl/rsa.h>
#define KEY_BITS 3072
#define DIGEST "MD5"
static const int weak_bits = 1024;
void f(int n) {
    int bits = 2048;
    bits = n;
    RSA_generate_key_ex(r, KEY_BITS, e, NULL);          // expect: RSA-3072
    RSA_generate_key_ex(r, weak_bits, e, NULL);         // expect: RSA-1024
    RSA_generate_key_ex(r, bits, e, NULL);              // expect: RSA
    EVP_get_digestbyname(DIGEST);                       // expect: MD5
    EVP_DigestInit_ex(c, EVP_sm3(), NULL);              // expect: SM3
    EVP_EncryptInit_ex(c, EVP_sm4_cbc(), NULL, k, iv);  // expect: SM4
    EC_KEY_new_by_curve_name(NID_sm2);                  // expect: SM2
}
