import "golang.org/x/crypto/bcrypt"

err := bcrypt.CompareHashAndPassword(hash, pw)
