$key = hash_pbkdf2('sha256', $password, $salt, 600000, 32);
