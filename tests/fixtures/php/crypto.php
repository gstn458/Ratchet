<p>Don't call md5('x') here</p>
<?php
// md5('comment')
#[Attribute]
function md5(string $x) { return Hasher::md5($x) . $this->sha1($x); }
$a = md5($input);                                          // expect: MD5
$b = \hash('sha256', $input);                              // expect: SHA-256
$c = hash('crc32b', $input);
$d = hash($algo, $input);                                  // expect: UNRESOLVED
$e = hash_hmac('sha1', $input, $key);                      // expect: HMAC-SHA-1
$f = openssl_encrypt($x, 'aes-128-cbc', $key);             // expect: AES-128
$k = openssl_pkey_new([
    'private_key_bits' => 2048,
    'private_key_type' => OPENSSL_KEYTYPE_RSA,             // expect: RSA-2048
]);
openssl_sign($x, $sig, $k, OPENSSL_ALGO_SHA256);           // expect: UNRESOLVED, SHA-256
openssl_public_encrypt($x, $out, $k);                      // expect: RSA
$p = sodium_crypto_sign_keypair();                         // expect: Ed25519
$q = sodium_crypto_box($m, $n, $p);                        // expect: X25519
$r = gmp_powm($g, $x, $p);                                 // expect: UNRESOLVED
$s = "md5('string')";
?>
<p>It's md5('outside')</p>
