require 'openssl'

dh = OpenSSL::PKey::DH.new(2048)
shared = dh.compute_key(peer_pub_key)
