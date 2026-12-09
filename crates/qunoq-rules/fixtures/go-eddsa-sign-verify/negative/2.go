// Expects ed25519.PrivateKey for signing
var pkey ed25519.PublicKey
if len(k) != ed25519.PublicKeySize {
