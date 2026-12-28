return hmac.New(sha512.New384, k).Sum(nil)
