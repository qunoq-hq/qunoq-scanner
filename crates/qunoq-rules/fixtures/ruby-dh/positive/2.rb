require 'openssl'

params = OpenSSL::PKey::DH.generate(2048)
File.write("dhparam.pem", params.to_pem)
