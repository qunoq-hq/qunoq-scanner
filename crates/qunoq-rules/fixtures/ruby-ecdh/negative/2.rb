require 'openssl'

# Comments only mention the API; the code derives an HMAC key, not an ECDH secret.
# key = OpenSSL::PKey::EC.new(pem); key.dh_compute_key(point)
def token_key(secret)
  OpenSSL::KDF.pbkdf2_hmac(secret, salt: "s", iterations: 600_000, length: 32, hash: "SHA256")
end
