<?php
use phpseclib4\Crypt\RSA;
$key = RSA::createKey(4096);                                // expect: RSA-4096
