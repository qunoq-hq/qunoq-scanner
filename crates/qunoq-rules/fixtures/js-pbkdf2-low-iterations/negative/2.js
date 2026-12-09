const key = crypto.pbkdf2Sync(password, salt, 310000, 64, 'sha256');
