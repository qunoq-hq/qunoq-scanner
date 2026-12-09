CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, passwordLen, salt, saltLen, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 1000, derivedKey, derivedKeyLen)
