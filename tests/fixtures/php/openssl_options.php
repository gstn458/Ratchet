<?php
function make(array $options) {
    return openssl_pkey_new($options);                      // expect: UNRESOLVED
}
