switch cert.SignatureAlgorithm {
case x509.SHA1WithRSA, x509.DSAWithSHA1:
	return "weak"
}
