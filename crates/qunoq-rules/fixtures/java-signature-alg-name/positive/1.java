class RsaSignatureAlgorithm {
    RsaSignatureAlgorithm(int bits) { this("RS" + bits, "SHA" + bits + "withRSA", bits); }
}
