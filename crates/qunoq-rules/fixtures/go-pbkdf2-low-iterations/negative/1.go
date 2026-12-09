dk := pbkdf2.Key([]byte(password), salt, 600000, 32, sha256.New)
