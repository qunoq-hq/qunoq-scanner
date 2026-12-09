key = OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 600000, 32, OpenSSL::Digest.new('SHA256'))
