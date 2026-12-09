encryptor = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).encryptor()
