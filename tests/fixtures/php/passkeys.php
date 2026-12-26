<?php
use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\ECDSA\ES384;                   // expect: ECDSA-P-384
use Cose\Algorithm\Signature\RSA\RS256;
use Cose\Algorithms;
use Jose\Component\Signature\Algorithm\PS512;

$offer = [
    new PublicKeyCredentialParameters('public-key', Algorithms::COSE_ALGORITHM_ES256),      // expect: ECDSA-P-256
    new PublicKeyCredentialParameters('public-key', Algorithms::COSE_ALGORITHM_RS1),        // expect: RSA, SHA-1
    ['type' => 'public-key', 'alg' => -257],                // expect: RSA
    ['type' => 'public-key', 'alg' => -99999],
];
$manager = Manager::create()->add(new ES256(), RS256::create());    // expect: ECDSA-P-256, RSA
$jws = [new PS512()];                                       // expect: RSA
$sent = ['algorithm' => SignatureAlgorithm::RSA_SHA512];    // expect: RSA
$old = SignatureAlgorithm::ECDSA_SHA1;                      // expect: ECDSA, SHA-1
