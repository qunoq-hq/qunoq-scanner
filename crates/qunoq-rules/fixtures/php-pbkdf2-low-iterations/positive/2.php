$key = hash_pbkdf2('sha256', $password, $salt, 100, 32);
