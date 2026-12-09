let valid = SecKeyVerifySignature(publicKey, .rsaSignatureMessagePKCS1v15SHA384, data, signature, &error)
