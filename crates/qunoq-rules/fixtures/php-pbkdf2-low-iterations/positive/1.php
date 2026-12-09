$key = hash_pbkdf2('sha256', $password, $salt, 1000, 32);
