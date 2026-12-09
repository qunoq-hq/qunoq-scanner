package pq

// X-Wing style hybrid: X25519 is half of an ML-KEM key exchange.
import (
	"crypto/mlkem"
	"golang.org/x/crypto/curve25519"
)

func keys() { dk, _ := mlkem.GenerateKey768(); _ = dk; _, _ = curve25519.X25519(nil, curve25519.Basepoint) }
