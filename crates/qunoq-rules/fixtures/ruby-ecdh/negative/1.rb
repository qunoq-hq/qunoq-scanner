require 'openssl'

# ECDSA signing: an EC key that never derives a shared secret.
def sign(private_key_pem, data)
  key = OpenSSL::PKey::EC.new(private_key_pem)
  key.sign(OpenSSL::Digest.new("SHA256"), data)
end
