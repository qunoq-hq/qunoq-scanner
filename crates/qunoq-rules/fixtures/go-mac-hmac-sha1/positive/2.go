return hmac.New(sha1.New, k).Sum(nil)
