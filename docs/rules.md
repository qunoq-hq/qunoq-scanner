# Detection rules

Generated with `qunoq rules --json`. Pattern rules cover source code, dependency manifests, certificates and TLS configuration. Binary (`BIN_*`) and OS package (`PKG_*`) checks are built in and listed at the end.

| Rule | Severity | Algorithm | Languages | Title |
|---|---|---|---|---|
| `CERT_PEM_FILE` | high | unknown |  | PEM Certificate File Detected |
| `DEP_BOUNCYCASTLE` | medium | unknown |  | BouncyCastle Cryptography Library |
| `DEP_CRYPTO_JS` | low | unknown |  | CryptoJS Library |
| `DEP_GO_CRYPTO` | medium | unknown |  | Go Cryptography Dependencies |
| `DEP_JAVA_SECURITY` | medium | unknown |  | Java Security/Crypto Dependencies |
| `DEP_JOSE_JWT_NODE` | medium | unknown |  | Node.js JWT/JOSE Library |
| `DEP_JOSE_JWT_PYTHON` | medium | unknown |  | Python JWT/JOSE Library |
| `DEP_LIBSODIUM` | low | unknown |  | Libsodium Cryptography Library |
| `DEP_NODE_FORGE` | medium | unknown |  | Node Forge Cryptography Library |
| `DEP_OPENSSL_BINDINGS` | medium | unknown |  | OpenSSL Language Bindings |
| `DEP_PYTHON_CRYPTO` | medium | unknown |  | Python Cryptography Library |
| `DEP_RUST_CRYPTO` | medium | unknown |  | Rust Cryptography Dependencies |
| `ECDSA_CRYPTO_GO` | high | ECDSA |  | ECDSA/ECDH Usage in Go |
| `ECDSA_KEYGEN_JAVA` | high | ECDSA |  | ECDSA/EC Key Generation in Java |
| `EC_CRYPTO_NODE` | high | ECDSA |  | Elliptic Curve Usage in Node.js |
| `EC_CRYPTO_PYTHON` | high | ECDSA |  | Elliptic Curve Usage in Python |
| `EC_PRIVATE_KEY` | high | ECDSA |  | EC Private Key File Detected |
| `JAVA_KEYSTORE` | medium | unknown |  | Java Keystore (JKS) Detected |
| `JWT_ES256` | high | ECDSA |  | JWT with ES256 Algorithm |
| `JWT_RS256` | high | RSA |  | JWT with RS256 Algorithm |
| `K8S_INGRESS_TLS` | medium | TLS |  | Kubernetes Ingress TLS Configuration |
| `NGINX_SSL_CONFIG` | medium | TLS |  | Nginx SSL/TLS Configuration |
| `OPENSSL_CONFIG` | medium | unknown |  | OpenSSL Configuration File |
| `PKCS12_KEYSTORE` | medium | unknown |  | PKCS#12 Keystore Detected |
| `RSA_CRYPTO_GO` | high | RSA |  | RSA Usage in Go |
| `RSA_CRYPTO_NODE` | high | RSA |  | RSA Usage in Node.js/JavaScript |
| `RSA_CRYPTO_PYTHON` | high | RSA |  | RSA Usage in Python |
| `RSA_KEYGEN_JAVA` | high | RSA |  | RSA Key Generation in Java |
| `RSA_PRIVATE_KEY` | high | RSA |  | RSA Private Key File Detected |
| `SSH_ECDSA_KEY` | high | ECDSA |  | SSH ECDSA Key Detected |
| `SSH_RSA_KEY` | high | RSA |  | SSH RSA Key Detected |
| `TLS_ECDHE_CIPHER` | medium | ECDH |  | TLS ECDHE Cipher Suite Configuration |
| `TLS_MIN_VERSION_CONFIG` | info | TLS |  | TLS Minimum Version Configuration |
| `TLS_RSA_CIPHER` | high | RSA |  | TLS RSA Cipher Suite Configuration |
| `TLS_VERSION_OLD` | high | TLS |  | Legacy TLS Version Configuration (< 1.2) |
| `c-cbc-no-auth` | low | AES-CBC | c, cpp | Cbc no auth (c-cpp) |
| `c-cipher-3des` | high | 3DES | c, cpp | Cipher 3des (c-cpp) |
| `c-cipher-des` | high | DES | c, cpp | Cipher des (c-cpp) |
| `c-cipher-rc4` | high | RC4 | c, cpp | Cipher rc4 (c-cpp) |
| `c-dsa-keygen` | high | DSA | c, cpp | Dsa keygen (c-cpp) |
| `c-ecb-mode` | high | AES-ECB | c, cpp | Ecb mode (c-cpp) |
| `c-hash-md5` | medium | MD5 | c, cpp | Hash md5 (c-cpp) |
| `c-hash-sha1` | medium | SHA-1 | c, cpp | Hash sha1 (c-cpp) |
| `c-hmac-md5` | medium | HMAC-MD5 | c, cpp | Hmac md5 (c-cpp) |
| `c-openssl-ec-keygen` | high | ECDSA | c, cpp | Openssl ec keygen (c-cpp) |
| `c-openssl-evp-pkey-constant` | high | RSA | c, cpp | Openssl evp pkey constant (c-cpp) |
| `c-openssl-rsa-keygen` | high | RSA | c, cpp | Openssl rsa keygen (c-cpp) |
| `c-oqs-pqc` | info | ML-KEM | c, cpp | Oqs pqc (c-cpp) |
| `c-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | c, cpp | Pbkdf2 low iterations (c-cpp) |
| `c-secp256k1-ecdh` | high | ECDH-secp256k1 | c, cpp | libsecp256k1 ECDH (c-cpp) |
| `c-secp256k1-ecdsa` | high | ECDSA-secp256k1 | c, cpp | libsecp256k1 ECDSA (c-cpp) |
| `c-secp256k1-schnorr` | high | Schnorr-secp256k1 | c, cpp | libsecp256k1 Schnorr (BIP-340) (c-cpp) |
| `c-sodium-kex-keygen` | high | X25519 | c, cpp | Sodium kex keygen (c-cpp) |
| `c-sodium-sign-keygen` | high | Ed25519 | c, cpp | Sodium sign keygen (c-cpp) |
| `c-ssl-old-protocol` | high | TLS1.0 | c, cpp | Ssl old protocol (c-cpp) |
| `cs-cbc-no-auth` | low | AES-CBC | csharp | Cbc no auth (csharp) |
| `cs-cipher-des` | high | DES | csharp | Cipher des (csharp) |
| `cs-cipher-rc2` | high | RC2 | csharp | Cipher rc2 (csharp) |
| `cs-cipher-tripledes` | high | 3DES | csharp | Cipher tripledes (csharp) |
| `cs-ecb-mode` | high | AES-ECB | csharp | Ecb mode (csharp) |
| `cs-keygen-dsa` | high | DSA | csharp | Keygen dsa (csharp) |
| `cs-keygen-ecdsa` | high | DSA | csharp | Keygen ecdsa (csharp) |
| `cs-keygen-rsa` | high | RSA | csharp | Keygen rsa (csharp) |
| `cs-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | csharp | Pbkdf2 low iterations (csharp) |
| `cs-tls-old-protocol` | high | TLS1.0 | csharp | Tls old protocol (csharp) |
| `cs-weak-hash` | medium | MD5 | csharp | Weak hash (csharp) |
| `go-cbc-no-auth` | low | AES-CBC | go | Cbc no auth (go) |
| `go-cipher-3des` | high | 3DES | go | Cipher 3des (go) |
| `go-cipher-aes-gcm` | info | AES-GCM | go | AES-GCM (go) |
| `go-cipher-des` | high | DES | go | Cipher des (go) |
| `go-cipher-rc4` | high | RC4 | go | Cipher rc4 (go) |
| `go-ecb-mode` | high | AES-ECB | go | Ecb mode (go) |
| `go-eddsa-import` | high | Ed25519 | go | EdDSA package import (go) |
| `go-eddsa-sign-verify` | high | Ed25519 | go | EdDSA sign/verify (go) |
| `go-hash-sha256` | info | SHA-256 | go | SHA-256 (go) |
| `go-hash-sha384` | info | SHA-384 | go | SHA-384 (go) |
| `go-hash-sha512` | info | SHA-512 | go | SHA-512 (go) |
| `go-hash-shake256` | info | SHAKE256 | go | SHAKE256 (go) |
| `go-kdf-bcrypt` | info | bcrypt | go | bcrypt password hashing (go) |
| `go-keygen-dsa` | high | DSA | go | Keygen dsa (go) |
| `go-keygen-ecdh` | high | ECDH | go | Keygen ecdh (go) |
| `go-keygen-ecdsa` | high | ECDSA | go | Keygen ecdsa (go) |
| `go-keygen-ed25519` | high | Ed25519 | go | Keygen ed25519 (go) |
| `go-keygen-rsa` | high | RSA | go | Keygen rsa (go) |
| `go-mac-hmac` | info | HMAC | go | HMAC, hash chosen elsewhere (go) |
| `go-mac-hmac-md5` | medium | HMAC-MD5 | go | Mac hmac md5 (go) |
| `go-mac-hmac-sha1` | info | HMAC-SHA1 | go | HMAC-SHA1 (go) |
| `go-mac-hmac-sha256` | info | HMAC-SHA256 | go | HMAC-SHA256 (go) |
| `go-mac-hmac-sha384` | info | HMAC-SHA384 | go | HMAC-SHA384 (go) |
| `go-mac-hmac-sha512` | info | HMAC-SHA512 | go | HMAC-SHA512 (go) |
| `go-otp-hmac-sha1` | info | HMAC-SHA1 | go | One-time passwords with HMAC-SHA1 (go) |
| `go-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | go | Pbkdf2 low iterations (go) |
| `go-pqc-usage` | info | ML-KEM | go | Pqc usage (go) |
| `go-tls-kex-classical` | high | ECDH | go | Classical-only TLS key exchange (go) |
| `go-tls-kex-fallback` | info | ECDH | go | Classical TLS key exchange next to a hybrid (go) |
| `go-tls-kex-hybrid` | info | X25519MLKEM768 | go | Post-quantum hybrid TLS key exchange (go) |
| `go-tls-old-protocol` | high | TLS1.0 | go | Tls old protocol (go) |
| `go-weak-hash` | medium | MD5 | go | Weak hash (go) |
| `go-x25519` | high | X25519 | go | X25519 key exchange (go) |
| `go-x509-sigalg` | high | RSA | go | X509 signature algorithm (go) |
| `go-x509-weak-sigalg` | medium | SHA-1 | go | X509 weak sigalg (go) |
| `java-bouncycastle-pqc` | info | ML-KEM | java, kotlin | Bouncycastle pqc (java-kotlin) |
| `java-cbc-no-auth` | low | AES-CBC | java, kotlin | Cbc no auth (java-kotlin) |
| `java-cipher-des` | high | DES | java, kotlin | Cipher des (java-kotlin) |
| `java-cipher-ecb` | high | AES-ECB | java, kotlin | Cipher ecb (java-kotlin) |
| `java-cipher-rc4` | high | RC4 | java, kotlin | Cipher rc4 (java-kotlin) |
| `java-cipher-tripledes` | high | 3DES | java, kotlin | Cipher tripledes (java-kotlin) |
| `java-keygen-dh` | high | DH | java, kotlin | Keygen dh (java-kotlin) |
| `java-keygen-dsa` | high | DSA | java, kotlin | Keygen dsa (java-kotlin) |
| `java-keygen-ec` | high | ECDSA | java, kotlin | Keygen ec (java-kotlin) |
| `java-keygen-rsa` | high | RSA | java, kotlin | Keygen rsa (java-kotlin) |
| `java-mac-hmac-md5` | medium | HMAC-MD5 | java, kotlin | Mac hmac md5 (java-kotlin) |
| `java-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | java, kotlin | Pbkdf2 low iterations (java-kotlin) |
| `java-pk-alg-name` | high | RSA | java, kotlin | Public-key algorithm name (java-kotlin) |
| `java-securerandom-sha1prng` | low | Insecure-RNG | java, kotlin | Securerandom sha1prng (java-kotlin) |
| `java-signature-alg-name` | high | RSA | java, kotlin | Signature algorithm name (java-kotlin) |
| `java-signature-classical` | high | RSA | java, kotlin | Signature classical (java-kotlin) |
| `java-tls-old-protocol` | high | TLS1.0 | java, kotlin | Tls old protocol (java-kotlin) |
| `java-weak-alg-name` | medium | MD5 | java, kotlin | Broken algorithm name (java-kotlin) |
| `java-weak-hash` | medium | MD5 | java, kotlin | Weak hash (java-kotlin) |
| `js-bcryptjs-cost-low` | medium | bcrypt-low-cost | js, ts | Bcryptjs cost low (js-ts) |
| `js-cbc-no-auth` | low | AES-CBC | js, ts | Cbc no auth (js-ts) |
| `js-cipher-3des` | high | 3DES | js, ts | Cipher 3des (js-ts) |
| `js-cipher-des` | high | DES | js, ts | Cipher des (js-ts) |
| `js-cipher-ecb` | high | AES-ECB | js, ts | Cipher ecb (js-ts) |
| `js-cipher-rc4` | high | RC4 | js, ts | Cipher rc4 (js-ts) |
| `js-dsa-keygen` | high | DSA | js, ts | Dsa keygen (js-ts) |
| `js-elliptic-ec` | high | ECDSA | js, ts | Elliptic ec (js-ts) |
| `js-forge-md5` | medium | MD5 | js, ts | Forge md5 (js-ts) |
| `js-forge-rsa-keygen` | high | RSA | js, ts | Forge rsa keygen (js-ts) |
| `js-forge-sha1` | medium | SHA-1 | js, ts | Forge sha1 (js-ts) |
| `js-hash-sha1-webcrypto` | medium | SHA-1 | js, ts | Hash sha1 webcrypto (js-ts) |
| `js-jwt-asymmetric` | high | RSA | js, ts | Jwt asymmetric (js-ts) |
| `js-jwt-es256k` | high | ECDSA-secp256k1 | js, ts | Jwt es256k (js-ts) |
| `js-jwt-hmac` | info | HMAC-SHA256 | js, ts | Jwt hmac (js-ts) |
| `js-jwt-none` | critical | JWT-none | js, ts | Jwt none (js-ts) |
| `js-keygen-ec` | high | ECDSA | js, ts | Keygen ec (js-ts) |
| `js-keygen-ed25519` | high | Ed25519 | js, ts | Keygen ed25519 (js-ts) |
| `js-keygen-rsa` | high | RSA | js, ts | Keygen rsa (js-ts) |
| `js-keygen-x25519` | high | X25519 | js, ts | Keygen x25519 (js-ts) |
| `js-math-random-near-secret` | medium | Insecure-RNG | js, ts | Math random near secret (js-ts) |
| `js-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | js, ts | Pbkdf2 low iterations (js-ts) |
| `js-tls-ciphers-weak` | high | TLS1.0 | js, ts | Tls ciphers weak (js-ts) |
| `js-tls-old-protocol` | high | TLS1.0 | js, ts | Tls old protocol (js-ts) |
| `js-weak-hash` | medium | MD5 | js, ts | Weak hash (js-ts) |
| `js-webcrypto-asymmetric` | high | bcrypt-low-cost | js, ts | Webcrypto asymmetric (js-ts) |
| `php-bcrypt-cost-low` | medium | bcrypt-low-cost | php | Bcrypt cost low (php) |
| `php-cbc-no-auth` | low | AES-CBC | php | Cbc no auth (php) |
| `php-cipher-3des` | high | 3DES | php | Cipher 3des (php) |
| `php-cipher-weak` | high | DES | php | Cipher weak (php) |
| `php-ecb-mode` | high | AES-ECB | php | Ecb mode (php) |
| `php-hash-weak` | medium | MD5 | php | Weak hash via hash() (php) |
| `php-jwt-ecdsa` | high | ECDSA | php | JWT ECDSA signature (php) |
| `php-jwt-rsa` | high | RSA | php | JWT RSA signature (php) |
| `php-keygen-dsa` | high | DSA | php | Keygen dsa (php) |
| `php-keygen-ec` | high | ECDSA | php | Keygen ec (php) |
| `php-keygen-rsa` | high | RSA | php | Keygen rsa (php) |
| `php-mcrypt-usage` | high | mcrypt | php | Mcrypt usage (php) |
| `php-openssl-rsa-encrypt` | high | RSA | php | OpenSSL RSA encryption (php) |
| `php-openssl-sign` | high | RSA/ECDSA | php | OpenSSL signature (php) |
| `php-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | php | Pbkdf2 low iterations (php) |
| `php-phpseclib-rsa` | high | RSA | php | phpseclib RSA (php) |
| `php-sodium-kx` | high | X25519 | php | libsodium X25519 key exchange (php) |
| `php-sodium-sign` | high | Ed25519 | php | libsodium Ed25519 signature (php) |
| `php-weak-hash` | medium | MD5 | php | Weak hash (php) |
| `py-cbc-no-auth` | low | AES-CBC | python | Cbc no auth (python) |
| `py-cipher-des` | high | DES | python | Cipher des (python) |
| `py-cipher-ecb` | high | Cipher-ECB | python | Cipher ecb (python) |
| `py-cipher-rc4` | high | RC4 | python | Cipher rc4 (python) |
| `py-dsa-keygen` | high | DSA | python | Dsa keygen (python) |
| `py-eddsa-import` | high | Ed25519 | python | EdDSA import from cryptography (python) |
| `py-eddsa-key` | high | Ed25519 | python | EdDSA key creation (python) |
| `py-jwt-asymmetric` | high | RSA | python | Jwt asymmetric (python) |
| `py-jwt-es256k` | high | ECDSA-secp256k1 | python | Jwt es256k (python) |
| `py-jwt-hmac` | info | HMAC-SHA256 | python | Jwt hmac (python) |
| `py-jwt-none` | critical | JWT-none | python | Jwt none (python) |
| `py-keygen-dh` | high | DH | python | Keygen dh (python) |
| `py-keygen-ec` | high | ECDSA | python | Keygen ec (python) |
| `py-keygen-rsa` | high | RSA | python | Keygen rsa (python) |
| `py-oqs-pqc` | info | ML-KEM | python | Oqs pqc (python) |
| `py-paramiko-dss` | high | DSA | python | Paramiko dss (python) |
| `py-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | python | Pbkdf2 low iterations (python) |
| `py-pqc-cryptography` | info | ML-KEM | python | ML-KEM / ML-DSA in cryptography (python) |
| `py-pyca-weak-hash` | medium | MD5 | python | MD5 / SHA-1 in cryptography (python) |
| `py-pycrypto-rsa-generate` | high | RSA | python | Pycrypto rsa generate (python) |
| `py-random-token` | medium | Insecure-RNG | python | Random token (python) |
| `py-rsa-package` | high | RSA | python | RSA via the rsa package (python) |
| `py-ssl-old-protocol` | high | TLS1.0 | python | Ssl old protocol (python) |
| `py-weak-hash` | medium | MD5 | python | Weak hash (python) |
| `py-x25519-kex` | high | X25519 | python | X25519/X448 key exchange (python) |
| `ruby-cbc-no-auth` | low | AES-CBC | ruby | Cbc no auth (ruby) |
| `ruby-cipher-des` | high | DES | ruby | Cipher des (ruby) |
| `ruby-cipher-rc4` | high | RC4 | ruby | Cipher rc4 (ruby) |
| `ruby-dh` | high | DH | ruby | Diffie-Hellman key exchange (ruby) |
| `ruby-ecb-mode` | high | AES-ECB | ruby | Ecb mode (ruby) |
| `ruby-ecdh` | high | ECDH | ruby | ECDH key exchange (ruby) |
| `ruby-keygen-dsa` | high | DSA | ruby | Keygen dsa (ruby) |
| `ruby-keygen-ec` | high | ECDSA | ruby | Keygen ec (ruby) |
| `ruby-keygen-rsa` | high | RSA | ruby | Keygen rsa (ruby) |
| `ruby-mac-hmac-md5` | medium | HMAC-MD5 | ruby | Mac hmac md5 (ruby) |
| `ruby-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | ruby | Pbkdf2 low iterations (ruby) |
| `ruby-weak-hash` | medium | MD5 | ruby | Weak hash (ruby) |
| `rust-cbc-no-auth` | low | AES-CBC | rust | Cbc no auth (rust) |
| `rust-cipher-des` | high | DES | rust | Cipher des (rust) |
| `rust-cipher-rc4` | high | RC4 | rust | Cipher rc4 (rust) |
| `rust-ecdh-keyagreement` | high | ECDH | rust | Ecdh keyagreement (rust) |
| `rust-keygen-ecdsa` | high | DSA | rust | Keygen ecdsa (rust) |
| `rust-keygen-rsa` | high | RSA | rust | Keygen rsa (rust) |
| `rust-mac-hmac-md5` | medium | HMAC-MD5 | rust | Mac hmac md5 (rust) |
| `rust-pbkdf2-low-iterations` | medium | PBKDF2-low-iterations | rust | Pbkdf2 low iterations (rust) |
| `rust-pqc-usage` | info | ML-KEM | rust | Pqc usage (rust) |
| `rust-weak-hash` | medium | MD5 | rust | Weak hash (rust) |
| `shell-openssl-des-cipher` | high | DES | shell | Openssl des cipher (shell) |
| `shell-openssl-ecparam` | high | ECDSA | shell | Openssl ecparam (shell) |
| `shell-openssl-genrsa` | high | RSA | shell | Openssl genrsa (shell) |
| `shell-openssl-newkey-rsa` | high | RSA | shell | Openssl newkey rsa (shell) |
| `shell-openssl-rc4-cipher` | high | RC4 | shell | Openssl rc4 cipher (shell) |
| `shell-ssh-keygen-dsa` | high | DSA | shell | Ssh keygen dsa (shell) |
| `shell-ssh-keygen-rsa` | high | RSA | shell | Ssh keygen rsa (shell) |
| `ssh-key-classical` | high | RSA | ssh | Key classical (ssh) |
| `swift-cc-cipher-des` | high | DES | swift | Cc cipher des (swift) |
| `swift-cc-cipher-rc4` | high | RC4 | swift | Cc cipher rc4 (swift) |
| `swift-cc-ecb-mode` | high | AES-ECB | swift | Cc ecb mode (swift) |
| `swift-cc-pbkdf2-low-rounds` | medium | PBKDF2-low-iterations | swift | Cc pbkdf2 low rounds (swift) |
| `swift-keygen-keyagreement` | high | ECDH | swift | Keygen keyagreement (swift) |
| `swift-keygen-signing` | high | ECDSA | swift | Keygen signing (swift) |
| `swift-rand-near-secret` | medium | Insecure-RNG | swift | Rand near secret (swift) |
| `swift-rsa-sign-pkcs1` | high | RSA | swift | Rsa sign pkcs1 (swift) |
| `swift-seckey-rsa` | high | RSA | swift | Seckey rsa (swift) |
| `swift-weak-hash` | medium | MD5 | swift | Weak hash (swift) |
| `xml-sig-pk` | high | RSA | java, kotlin, csharp, python, go, javascript, typescript, ruby, php, xml | XML Signature / Encryption public-key algorithm |
| `xml-sig-weak` | medium | SHA-1 | java, kotlin, csharp, python, go, javascript, typescript, ruby, php, xml | XML Signature / Encryption broken algorithm |

## Built-in binary and package checks

| Rule | What it reports |
|---|---|
| `BIN_LINKED_LIB` | A crypto library the binary links dynamically (OpenSSL, GnuTLS, NSS, Mbed TLS, wolfSSL, libsodium, Libgcrypt, Nettle, Windows CNG/CryptoAPI, Apple Security, liboqs). Inventory only. |
| `BIN_EMBEDDED_LIB` | A statically compiled library found by its version string (OpenSSL, LibreSSL, BoringSSL, Mbed TLS, wolfSSL). |
| `BIN_EOL_CRYPTO_LIB` | OpenSSL 1.x or 3.1 linked or embedded: end of life, no post-quantum algorithms. Medium. |
| `BIN_SYMBOL` | Algorithm use shown by imported or defined symbols (for example `RSA_generate_key_ex`, `ECDSA_sign`, `MD5_Init`, `OQS_KEM_new`). |
| `BIN_GO_TLS` | The Go TLS stack and its version: Go 1.24+ offers X25519MLKEM768 by default. |
| `BIN_GO_STDLIB` | Go crypto packages pulled in by the standard TLS/X.509 code. Inventory only. |
| `BIN_RUST_CRATE` | Rust crypto crates compiled into the binary, matched against the library catalog. |
| `PKG_CRYPTO_LIB` | Crypto library OS packages (dpkg, apk) and their versions. |
| `PKG_EOL_CRYPTO_LIB` | End-of-life OpenSSL OS package. Medium. |
| `PKG_OPENSSH` | OpenSSH version and whether it offers post-quantum key exchange by default. |
