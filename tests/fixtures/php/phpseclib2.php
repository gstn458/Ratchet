<?php
use phpseclib\Crypt\RSA;

$rsa = new RSA();                                           // expect: RSA
$pair = $rsa->createKey();                                  // expect: RSA-1024
$pair = $rsa->createKey(4096);                              // expect: RSA-4096
$rsa->setHash('sha256');                                    // expect: SHA-256
