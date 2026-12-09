dk := pbkdf2.Key([]byte(password), salt, 100, 32, sha256.New)
