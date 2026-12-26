int offer(fido_cred_t *cred) { return fido_cred_set_type(cred, COSE_ES256); }   // expect: ECDSA-P-256
