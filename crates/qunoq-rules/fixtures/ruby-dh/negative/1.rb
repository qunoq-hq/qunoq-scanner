require 'openssl'

# A DH-named constant, not a key exchange.
DH_GROUP = "ffdhe2048"
key = OpenSSL::PKey::RSA.new(2048)
