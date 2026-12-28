return hmac.New(sha512.New, k).Sum(nil)
