#include <sodium.h>
#include <mbedtls/rsa.h>
#include <bcrypt.h>
void f() {
    crypto_box_keypair(pk, sk);                                   // expect: X25519
    crypto_sign_detached(sig, nullptr, m, n, sk);                 // expect: Ed25519
    crypto_secretbox_easy(c, m, n, nonce, k);
    mbedtls_rsa_gen_key(&rsa, rng, &ctr, 2048, 65537);            // expect: RSA-2048
    mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP384R1, &k, rng, &c);   // expect: ECDSA-P-384
    BCryptOpenAlgorithmProvider(&h, BCRYPT_ECDSA_P256_ALGORITHM, 0, 0); // expect: ECDSA-P-256
}
