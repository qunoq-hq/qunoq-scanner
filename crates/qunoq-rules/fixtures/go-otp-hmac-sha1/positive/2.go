import "github.com/pquerna/otp/totp"

func ok(code, secret string) bool { return totp.Validate(code, secret) }
