key_p256dh = OpenSSL::PKey::EC.generate('prime256v1')   # expect: ECDH-P-256
