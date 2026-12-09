encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
