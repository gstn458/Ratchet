#include <openssl/evp.h>
#if 0
MD5(a, b, c);
#if X
SHA1(a, b, c);
#endif
#else
MD5(a, b, c); // expect: MD5
#endif
#if DEBUG
SHA1(a, b, c); // expect: SHA-1
#endif
/* #if 0 */
RC4(k, n, a, b); // expect: RC4
EVP_get_cipherbyname("ARIA-256-CBC"); // expect: ARIA-256
EVP_seed_cbc(); // expect: SEED
EVP_get_digestbyname("sha512-256"); // expect: SHA-512/256
system("openssl genrsa -out k 1024"); // expect: RSA-1024
