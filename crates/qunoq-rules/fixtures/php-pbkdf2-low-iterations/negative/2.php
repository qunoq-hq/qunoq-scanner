$key = hash_pbkdf2('sha256', $password, $salt, 210000, 32);
