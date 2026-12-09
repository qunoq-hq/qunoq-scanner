curve := ecdh.P256()
priv, err := curve.GenerateKey(rand.Reader)
