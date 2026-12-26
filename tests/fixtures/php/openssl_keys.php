<?php
class Keys {
    private $options = ['private_key_bits' => 3072];
    const CURVE = ['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC];     // expect: ECDSA-P-256

    function usual() { return openssl_pkey_new(); }                         // expect: RSA
    function inline() { return openssl_pkey_new(['private_key_bits' => 1024]); }    // expect: RSA-1024
    function merged($long) {
        $bits = $long ? 4096 : 2048;
        $config = array_merge(['digest_alg' => 'sha512', 'private_key_bits' => $bits], $this->extra());
        return openssl_pkey_new($config);                                   // expect: RSA-2048
    }
    function assigned() {
        $config = array();
        $config['private_key_bits'] = 4096;
        return openssl_pkey_new($config);                                   // expect: RSA-4096
    }
    function elsewhere() {
        $config = $this->config();
        return openssl_pkey_new($config);                                   // expect: RSA-4096
    }
    private function config(): array { return ['private_key_bits' => 4096]; }
    private function extra(): array { return []; }
    function property() { return openssl_pkey_new($this->options); }        // expect: RSA-3072
    function constant() { return openssl_pkey_new(self::CURVE); }
    function chosen($type) { return openssl_pkey_new(['private_key_type' => $type]); }      // expect: UNRESOLVED
    function parts($d) { return openssl_pkey_new(['ec' => ['curve_name' => 'secp384r1', 'd' => $d]]); }     // expect: ECDSA-P-384
    function either($rsa, $p) {
        if ($rsa) {
            $args = ['rsa' => ['n' => $p]];
        } else {
            $args = ['dsa' => ['p' => $p]];
        }
        return openssl_pkey_new($args);                                     // expect: DSA, RSA
    }
}
