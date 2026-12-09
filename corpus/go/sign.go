package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func main() {
	rsa.GenerateKey(rand.Reader, 2048)
}
