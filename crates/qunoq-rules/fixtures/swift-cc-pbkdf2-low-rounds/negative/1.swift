CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), password, passwordLen, salt, saltLen, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600000, derivedKey, derivedKeyLen)
