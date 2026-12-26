<?php
namespace App;

use App\Models\DES;
use phpseclib3\Crypt\AES;
use phpseclib3\Crypt\DSA;                                   // expect: DSA
use phpseclib3\Crypt\Hash;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RC4;
use phpseclib3\Crypt\RSA as RSACrypt;
use phpseclib3\Crypt\{EC, TripleDES as Three};

class Keys {
    // new RC4() in a comment
    public function old(DSA\PublicKey $key) { return new RC4(); }           // expect: RC4
    public function three() { return new Three('cbc'); }                    // expect: 3DES
    public function model() { return new DES(); }
    public function make($bits) {
        if ($bits !== 1024 && $bits !== 4096) {
            $bits = 1024;
        }
        return RSACrypt::createKey($bits);                                  // expect: RSA-1024
    }
    public function given($bits) { return RSACrypt::createKey($bits); }     // expect: RSA
    public function usual() { return RSACrypt::createKey(); }               // expect: RSA-2048
    public function chosen($long) {
        $bits = $long ? 4096 : 3072;
        return RSACrypt::createKey($bits);                                  // expect: RSA-3072
    }
    public function curve() { return EC::createKey('Ed25519'); }            // expect: Ed25519
    public function nist() { return EC::createKey('nistp256'); }            // expect: ECDSA-P-256
    public function full() { return new \phpseclib3\Crypt\Blowfish('cbc'); }    // expect: Blowfish
    public function load($pem) { return PublicKeyLoader::load($pem); }      // expect: UNRESOLVED
    public function parse($pem) { return RSACrypt::loadPrivateKey($pem); }  // expect: RSA
    public function sign($key, $data) {
        return $key
            ->withHash('sha1')                                              // expect: SHA-1
            ->withMGFHash('sha512')                                         // expect: SHA-512
            ->sign($data);
    }
    public function hash() { return new Hash('md5'); }                      // expect: MD5
    public function cipher($password, $salt) {
        $aes = new AES('cbc');                                              // expect: AES
        $aes->setPassword($password, 'pbkdf2', 'sha1', $salt);              // expect: HMAC-SHA-1
        return $aes;
    }
}
