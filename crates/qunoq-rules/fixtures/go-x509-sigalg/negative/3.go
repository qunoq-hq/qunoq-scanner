var supported = map[x509.SignatureAlgorithm]bool{
	x509.SHA256WithRSA:   true,
}
func ok(c *x509.Certificate) bool { return c.SignatureAlgorithm == x509.ECDSAWithSHA256 }
	case x509.DSAWithSHA256,
		x509.SHA512WithRSA:
