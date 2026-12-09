from cryptography.hazmat.primitives.asymmetric import padding, x448

peer = x448.X448PublicKey.from_public_bytes(data)
