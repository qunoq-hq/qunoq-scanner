package x

import "crypto/sha1"

func id(b []byte) [20]byte { return sha1.Sum(b) }
