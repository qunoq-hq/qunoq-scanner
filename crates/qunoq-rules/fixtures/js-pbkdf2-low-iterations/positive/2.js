const key = crypto.pbkdf2Sync(password, salt, 100, 64, 'sha256');
