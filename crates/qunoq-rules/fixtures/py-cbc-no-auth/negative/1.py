encryptor = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
