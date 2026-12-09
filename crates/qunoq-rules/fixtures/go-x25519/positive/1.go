package age

import "golang.org/x/crypto/curve25519"

func share(e, pub []byte) ([]byte, error) { return curve25519.X25519(e, pub) }
