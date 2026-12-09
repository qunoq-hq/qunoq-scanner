# How findings and grades are scored

## Which assets become findings

Every detected use of cryptography is an **asset** in the inventory. An asset becomes a **finding** when the
detection confidence is at least 0.75 and either:

- the algorithm is breakable by a large quantum computer (RSA, ECDSA, ECDH, finite-field DH, EdDSA, DSA), or
- it is broken today without one (MD5, SHA-1, DES/3DES, RC4, RC2, ECB mode, TLS below 1.2, JWT `none`), or
- it is an end-of-life OpenSSL (1.x or 3.1) in a binary or an OS package.

AES, ChaCha20, SHA-2, SHA-3 and HMAC are listed as quantum-safe. ML-KEM, ML-DSA, SLH-DSA and hybrids such as
X25519MLKEM768 are listed as post-quantum.

## Severity

Quantum-vulnerable findings get a priority score from 0 to 100 from these factors: production code, internet
exposure, harvest-now-decrypt-later exposure (key exchange and encryption) or long-lived signatures (code
signing, certificates), sensitive data, business criticality, whether a fix is available, and whether the
algorithm is already weak (for example RSA-1024). 85 or more is critical, 65 or more is high, 45 or more is
medium. The CLI assumes production code handling confidential data, because it cannot know otherwise.

Fixed severities: MD5 and SHA-1 are medium (broken, but not by quantum computers); end-of-life crypto libraries
are medium (one upgrade fixes every use); CA trust-store bundles are low (they are public roots, not keys you own).

## Readiness grade

```
penalty = 12 × critical + 6 × high + 2.5 × medium + 0.5 × low
score   = round(100 × e^(−penalty / 60))
```

Findings in tests, examples and vendored code count for 0.25 each instead of 1. Findings accepted by the
policy file do not count. Grades: A is 90 or more, B 75 or more, C 60 or more, D 40 or more, F below 40.

"Biggest wins" shows, for each algorithm, the score you would reach by replacing it everywhere.

## Endpoint grade (`qunoq tls`, `qunoq ssh`)

Start at 100 and subtract 25 per high issue, 12 per medium and 5 per low, then use the same letter bands.
For TLS, the high issues are: no post-quantum hybrid key exchange, TLS 1.0 or 1.1 accepted, an expired
certificate, and an RSA certificate key below 2048 bits.
