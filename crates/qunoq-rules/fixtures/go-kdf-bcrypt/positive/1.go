import "golang.org/x/crypto/bcrypt"

hash, err := bcrypt.GenerateFromPassword(pw, bcrypt.DefaultCost)
