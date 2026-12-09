# Hybrid mlkem768x25519: X25519 is half of a post-quantum key exchange.
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

mlkem_key = mlkem.MLKEM768PrivateKey.generate()
x25519_key = X25519PrivateKey.generate()
