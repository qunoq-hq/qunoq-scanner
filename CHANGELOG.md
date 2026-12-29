# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

First public release.

- Source code scanning with 206 rules (Java, Kotlin, Python, Go, JavaScript/TypeScript, C/C++, C#, Rust, Ruby, PHP, Swift, shell), plus dependency manifests for 9 package ecosystems,
  certificates and keys, and TLS server configuration.
- Compiled binary analysis (ELF, Mach-O, PE): linked crypto libraries, embedded OpenSSL versions, crypto
  symbols, Go standard-library crypto and TLS stack version, Rust crypto crates.
- Container image scanning from `docker save` / OCI archives, including dpkg and apk OS packages.
- `qunoq tls` and `qunoq ssh` endpoint checks, including post-quantum hybrid key exchange detection.
- Readiness grade (A to F), terminal, JSON, SARIF 2.1.0, CycloneDX 1.6 CBOM, CSV, Markdown and HTML output.
- `qunoq ci` and a GitHub Action with SARIF upload; GitLab CI, Jenkins, Azure Pipelines and generic examples.
- `qunoq.toml` policy: fail threshold, excludes, and allow entries with reasons and expiry dates.
- Opt-in upload of findings metadata (never source code) to a Qunoq account.
- `--audit` for scanning code you don't own: reads every file (ignored files, docs and files up to 128 MB) and does
  not apply the scanned repository's `qunoq.toml`.
- Reports list every file found but not read, with the reason (`files_not_read`), instead of skipping silently.
- The JSON report lists every dependency the manifests declare (`dependencies`), not only cryptography libraries:
  ecosystem, name, version requirement, scope (runtime, dev, test, build, optional, peer, indirect), the manifest
  and line, and the algorithm when it is a known crypto library.
- Crypto paths from lockfiles (`dependency_graph`): how each crypto library is reached, path counts, and a
  completeness label per lockfile or manifest. Reads npm, pnpm, Yarn, Cargo, Go, Poetry, uv, pip-compile, Pipfile,
  Composer, Bundler and NuGet lockfiles without installing anything. The CBOM gains library components, a
  `dependencies` graph and `compositions`.
- Crypto paths also read bun.lock, npm lockfile version 1, pdm.lock, CocoaPods Podfile.lock and Elixir mix.lock,
  and the library catalog gains the OpenSSL-Universal and BoringSSL-GRPC pods.
- Crypto paths say which libraries the code itself calls: imports in Python, JavaScript and TypeScript, Go and Rust
  files are matched to the graph (`used_in`), and each crypto finding in those files is tied to the library that
  provides it (`assets`). Findings from Node.js `crypto`, Go's `crypto/...` or Python's `hashlib` get a standard-library
  node. Libraries the catalog marks as offering post-quantum algorithms carry `pqc: true`.
- `--sbom` and `--format sbom`: a CycloneDX 1.6 SBOM of every package the committed lockfiles and manifests name.
- Go: ML-DSA from `crypto/mldsa` with its parameter set; TLS key exchange choices (`tls.X25519`, `tls.CurveP256`,
  `tls.X25519MLKEM768` and the other hybrids), graded only when the file offers no hybrid; and, as inventory that never
  affects the grade, AES-GCM, HMAC, SHA-256/384/512, SHAKE256, bcrypt and HMAC-SHA-1 one-time passwords.
- The CBOM names the scanned project and commit (`metadata.component`), read from the local `.git` folder. Set
  `QUNOQ_PROJECT` to override the name.
