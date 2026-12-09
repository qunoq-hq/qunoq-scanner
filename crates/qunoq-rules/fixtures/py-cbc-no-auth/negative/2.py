# Prefer an authenticated mode over the unauthenticated block-cipher mode here.
encryptor = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
