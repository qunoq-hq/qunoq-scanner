unsigned char *out = HMAC(EVP_md5(), key, keylen, data, datalen, NULL, NULL);
