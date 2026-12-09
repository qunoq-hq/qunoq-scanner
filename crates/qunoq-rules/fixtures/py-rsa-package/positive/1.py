import rsa as pyrsa

signature = pyrsa.sign(message, private_key, "SHA-256")
