# How findings and grades are scored

## Which assets become findings

Every detected use of cryptography is an **asset** in the inventory. An asset becomes a **finding** when the
detection confidence is at least 0.75 and either:

- the algorithm is breakable by a large quantum computer (RSA, ECDSA, ECDH, finite-field DH, EdDSA, DSA), or
- it is broken today without one (MD5, SHA-1, DES/3DES, RC4, RC2, ECB mode, TLS below 1.2, JWT `none`), or
- it is an end-of-life OpenSSL (1.x or 3.1) in a binary or an OS package.

A library in a dependency manifest is listed in the inventory but is not a finding by itself: depending on
`cryptography` or `openssl` says nothing about which algorithms the code uses, and the code findings do. The
exception is a library the catalog flags as deprecated or as offering only a broken primitive.

AES, ChaCha20, SHA-2, SHA-3 and HMAC are listed as quantum-safe. ML-KEM, ML-DSA, SLH-DSA and hybrids such as
X25519MLKEM768 are listed as post-quantum.

## Severity

Quantum-vulnerable findings get a priority score from 0 to 100 from these factors: production code, internet
exposure, harvest-now-decrypt-later exposure (key exchange and encryption) or long-lived signatures (code
signing, certificates), sensitive data, business criticality, whether a fix is available, and whether the
algorithm is already weak (for example RSA-1024). 85 or more is critical, 65 or more is high, 45 or more is
medium. The CLI assumes production code handling confidential data, because it cannot know otherwise.

MD5 and SHA-1 depend on what the hash is for, which the scanner reads from the call and the lines around it:

| Use | Examples | Result |
|---|---|---|
| Security | passwords, signatures, tokens, secrets, salts, auth code | medium finding |
| Not security | cache keys, ETags, checksums, file names, IDs, hashing a literal or class name, `usedforsecurity=False`, HMAC | inventory only |
| Unclear | nothing nearby says either way | low finding |

Other fixed severities: end-of-life crypto libraries
are medium (one upgrade fixes every use); CA trust-store bundles are low (they are public roots, not keys you own).

## Readiness grade

```
penalty = 12 × critical + 6 × high + 2.5 × medium + 0.5 × low
score   = round(100 × e^(−penalty / 60))
```

Findings in tests, examples, fixtures and docs are listed but do not count: that code doesn't ship. Findings
in vendored code (`vendor/`, `node_modules/`, `third_party/`, ...) count for 0.25 each: it ships, but you fix
it by upgrading. Findings accepted by the policy file do not count. Grades: A is 90 or more, B 75 or more, C 60 or more, D 40 or more, F below 40.

"Fix first" lists the three algorithms whose replacement raises the score most, what to move each one to (picked from
how your code uses it: ML-DSA for signatures, ML-KEM or the X25519MLKEM768 hybrid for key exchange and encryption,
SHA-256 for broken hashes), and the score you would reach by replacing it everywhere in the code you ship.

## Endpoint grade (`qunoq tls`, `qunoq ssh`)

Start at 100 and subtract 25 per high issue, 12 per medium and 5 per low, then use the same letter bands.
For TLS, the high issues are: no post-quantum hybrid key exchange, TLS 1.0 or 1.1 accepted, an expired
certificate, and an RSA certificate key below 2048 bits.
