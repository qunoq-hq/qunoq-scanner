switch cert.SignatureAlgorithm {
case x509.SHA256WithRSA, x509.ECDSAWithSHA384:
	return true
}
