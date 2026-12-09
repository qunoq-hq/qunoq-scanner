sig, err := ed25519Key.Sign(rand.Reader, []byte(signingString), crypto.Hash(0))
