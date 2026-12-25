require "openssl"
# OpenSSL::PKey::RSA.new(1024) in a comment
class Demo
  def run(name)
    key = OpenSSL::PKey::RSA.new(2048)                    # expect: RSA-2048
    key = OpenSSL::PKey::RSA.generate 4096                # expect: RSA-4096
    ec = OpenSSL::PKey::EC.generate("prime256v1")         # expect: ECDSA-P-256
    ed = OpenSSL::PKey.generate_key("ED25519")            # expect: Ed25519
    a = Digest::MD5.hexdigest("x")                        # expect: MD5
    b = OpenSSL::Digest.new("SHA256")                     # expect: SHA-256
    c = OpenSSL::Digest::SHA1.new                         # expect: SHA-1
    d = OpenSSL::Digest.new(name)                         # expect: UNRESOLVED
    e = OpenSSL::HMAC.hexdigest("SHA256", k, "data")      # expect: HMAC-SHA-256
    e = OpenSSL::HMAC.digest(OpenSSL::Digest.new("SHA1"), k, "data") # expect: HMAC-SHA-1, SHA-1
    f = OpenSSL::Cipher.new("aes-256-gcm").encrypt        # expect: AES-256
    ctx.min_version = OpenSSL::SSL::TLS1_VERSION          # expect: TLSv1.0
    JWT.encode(payload, key, "RS256")                     # expect: RSA
    g.to_bn.mod_exp(x, p)                                 # expect: UNRESOLVED
    "OpenSSL::PKey::RSA.new(1024) #{name}"
    My::Digest::MD5.new
  end
end
