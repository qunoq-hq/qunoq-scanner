dk := pbkdf2.Key([]byte(password), salt, 1000, 32, sha256.New)
