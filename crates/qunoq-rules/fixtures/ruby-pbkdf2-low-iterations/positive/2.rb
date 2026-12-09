key = OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 100, 32, digest)
