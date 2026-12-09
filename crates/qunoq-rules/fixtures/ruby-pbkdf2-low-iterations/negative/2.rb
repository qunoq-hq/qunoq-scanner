key = OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 210000, 32, digest)
