PKCS5_PBKDF2_HMAC(password, strlen(password), salt, sizeof(salt), 1000, EVP_sha256(), 32, out);
