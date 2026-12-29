# Qunoq Scanner

**Find the cryptography in your code, binaries, container images and servers, and see what quantum computers will break.**

[![CI](https://github.com/qunoq-hq/qunoq-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/qunoq-hq/qunoq-scanner/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

`qunoq` is a free, open-source command-line scanner for post-quantum readiness. It builds an inventory of the
keys, certificates, algorithms and crypto libraries you use, grades how exposed you are, and tells you what to
replace and with what (ML-KEM, ML-DSA and the X25519MLKEM768 hybrid, per NIST FIPS 203 and 204).

It runs on your machine or in your CI runner. Your source code never leaves it.

To check a public GitHub or GitLab repository without installing anything, paste it at
[qunoq.com/qunoq-open-scanner](https://qunoq.com/qunoq-open-scanner). Those results are public, and each repository keeps its scan history.

```
$ qunoq scan .

 qunoq 0.1.0 · post-quantum readiness
 .  directory · 1284 files in 0.6s · 37 crypto assets

  C   68/100  Your code relies on cryptography a quantum computer can break.
              3 high · 2 medium · 1 low in your code  ·  2 findings in tests and examples, not graded (--all lists them)

 Fix first
  1  RSA-2048     3 uses  → ML-KEM                     68 → 84
  2  ECDSA         1 use  → ML-DSA                     68 → 74
  3  SHA-1         1 use  → SHA-256                    68 → 70

 In your code
  HIGH     RSA-2048         Key exchange            src/tls/client.go:42
  HIGH     RSA-2048         Key exchange            src/tls/server.go:77
  HIGH     RSA-2048         Key generation          scripts/gen_keys.sh:3
  MEDIUM   ECDSA            Digital signature       services/auth/jwt.py:17
  MEDIUM   SHA-1            Hashing (security use)  services/auth/tokens.rb:8
  LOW      MD5              Hashing                 web/cache.js:31

 Inventory
  Quantum-vulnerable  RSA-2048 ×3, ECDSA ×1
  Broken or review    SHA-1 ×1, MD5 ×1
  Quantum-safe        AES-256-GCM ×12, SHA-256 ×19

 Next
  Full report in your browser    qunoq scan . --html report.html
  Fail CI on high findings       qunoq ci --fail-on high
  Accept what you can't fix yet  qunoq init
```

## What it scans

| Target | Command | What it finds |
|---|---|---|
| Source code | `qunoq scan .` | 206 rules across Java, Kotlin, Python, Go, JavaScript/TypeScript, C/C++, C#, Rust, Ruby, PHP, Swift and shell scripts: key generation, signing, key exchange, ciphers, hashes, JWT algorithms |
| Dependencies | `qunoq scan .` | Crypto libraries in npm, PyPI, Maven/Gradle, Go modules, Cargo, RubyGems, Composer, NuGet and Swift manifests |
| Keys and certificates | `qunoq scan .` | PEM/DER certificates and keys: algorithm, key size, expiry; CA bundles collapse to one line |
| Config files | `qunoq scan .` | TLS versions and cipher suites in nginx, Apache and other server configs (.conf, .cfg, YAML, JSON, XML, properties) |
| Compiled binaries | `qunoq scan ./bin/app` | ELF, Mach-O and PE files: linked crypto libraries (OpenSSL, BoringSSL, Mbed TLS, CNG, ...), embedded OpenSSL versions, crypto symbols, Go and Rust crypto packages |
| Container images | `qunoq scan image.tar` | Images saved with `docker save` or `podman save`: OS crypto packages (OpenSSL, OpenSSH, GnuTLS, ...) and everything above for the application layers |
| TLS endpoints | `qunoq tls example.com` | Protocol versions, post-quantum hybrid key exchange, cipher, certificate key and expiry, HSTS |
| SSH servers | `qunoq ssh git.example.com` | Key exchange (mlkem768x25519, sntrup761x25519 or classical), host key, cipher and MAC algorithms |

Scanning a directory, file or image is fully offline. `tls` and `ssh` make ordinary client connections, the same
ones a browser or `ssh` client makes, and never log in. Only probe systems you own or have permission to test.

## Install

**From source** (Rust 1.80 or later):

```bash
cargo install --git https://github.com/qunoq-hq/qunoq-scanner qunoq-cli
```

**Coming with the first release.** These do not work yet, because no release has been published:

- Prebuilt binaries for Linux, macOS and Windows on [Releases](https://github.com/qunoq-hq/qunoq-scanner/releases),
  and an install script that checks the SHA-256 checksum of the download:

  ```bash
  curl -fsSL https://raw.githubusercontent.com/qunoq-hq/qunoq-scanner/main/scripts/install.sh | sh
  ```

- A Docker image:

  ```bash
  docker run --rm -v "$PWD:/src" ghcr.io/qunoq-hq/qunoq-scanner qunoq scan .
  ```

## Usage

```bash
qunoq scan .                                  # terminal summary with a grade
qunoq scan . --all                            # list every finding
qunoq scan . --html report.html               # also write a self-contained HTML report
qunoq scan . --format json > qunoq.json       # full JSON report
qunoq scan . --sarif qunoq.sarif              # SARIF 2.1.0 for GitHub code scanning and IDEs
qunoq scan . --cbom qunoq.cdx.json            # CycloneDX 1.6 cryptographic bill of materials (CBOM)
qunoq scan . --sbom sbom.cdx.json             # CycloneDX 1.6 SBOM of every package in the lockfiles
qunoq scan ./dist/server                      # a single binary
qunoq scan ./their-repo --audit               # someone else's code: read every file, ignore their qunoq.toml
docker save myapp:latest -o myapp.tar && qunoq scan myapp.tar
qunoq tls example.com api.example.com:8443    # TLS endpoints
qunoq tls --targets-file hosts.txt -f html -o endpoints.html
qunoq ssh git.example.com bastion.example.com:2222
qunoq rules                                   # list detection rules
```

Output formats: `text` (default), `json`, `sarif`, `cbom`, `sbom`, `csv`, `html` and `markdown`. Use `--format` for
standard output, or `--sarif`, `--cbom`, `--sbom`, `--json`, `--html` and `--markdown` to write several files in one run.

The HTML report is a single file that opens offline in any browser: a grade, the findings you can search and
filter, the code around each one with the fix, the full crypto inventory, and a light and dark theme.
To see one, download [`docs/assets/sample-report.html`](docs/assets/sample-report.html) and open it.

Exit codes: `0` passed, `1` the policy failed, `2` the scan could not run.

### What gets read

An everyday scan follows `.gitignore` and `.ignore`, skips docs (Markdown, reStructuredText, AsciiDoc) and files over
4 MB, and applies the repository's `qunoq.toml`. With `--audit`, meant for checking code you don't own, every file is
read: ignored files, docs and files up to 128 MB included, and the scanned repository's own `qunoq.toml` is not
applied, so it can't hide files or accept its own findings. Either way, the JSON report lists any file found but not
read, with the reason (`files_not_read`), and symbolic links are listed rather than followed.

The JSON report also lists every dependency declared in package.json, pyproject.toml, requirements.txt, Pipfile,
go.mod, Cargo.toml, pom.xml, build.gradle, Gemfile, .gemspec, composer.json, Package.swift, Podfile and .NET project
files (`dependencies`), marking the known cryptography libraries.

From committed lockfiles it also works out how each cryptography library got into the project
(`dependency_graph`): for example `app → express-jwt → jsonwebtoken`. It reads package-lock.json, pnpm-lock.yaml,
yarn.lock (classic and Berry), Cargo.lock, go.mod, poetry.lock, uv.lock, pip-compile output with `# via` comments,
Pipfile.lock, composer.lock, Gemfile.lock and NuGet packages.lock.json, plus:

- bun.lock (Bun 1.2 and later): workspaces and nested copies of packages; bun.lockb stays unread.
- package-lock.json version 1 (npm 6 and older): the nested `dependencies` tree and each package's `requires`.
- pdm.lock: links from each package's requirement strings; direct dependencies from pyproject.toml.
- Podfile.lock (CocoaPods): a subspec such as `Firebase/Core` counts as part of its pod, `Firebase`.
- mix.lock (Elixir): Hex and git dependencies; direct dependencies from the `deps` list in mix.exs.

Nothing is installed, resolved or fetched, so every source is labeled with what it can tell:

- `complete`: the lockfile records every package and the links between them.
- `partial`: every package is known but not always what brings it in (go.mod's indirect modules, Pipfile.lock,
  a mix.lock with git dependencies or no mix.exs).
- `direct_only`: a manifest with no lockfile, so only its own dependencies are known.
- `not_read`: a lockfile the scanner can't read (bun.lockb is binary), or a second lockfile in the same folder.

The report keeps only the packages on a path to a cryptography library, with the number of paths to each library
and up to 20 of the shortest. With `--cbom`, the CBOM adds those packages as `library` components with their
package URLs, a `dependencies` graph, and a `compositions` entry per source marking it complete or incomplete.

The scan also reads the imports in Python, JavaScript and TypeScript, Go and Rust files to tell which of those
libraries the repository's own code calls (`used_in`), and ties each crypto finding in such a file to the library
that provides its algorithm (`assets`). A finding that comes from the language's own crypto, such as Node.js
`crypto`, Go's `crypto/...` packages or Python's `hashlib`, gets a library of its own in the graph.

`--sbom FILE` (or `--format sbom`) writes a CycloneDX 1.6 SBOM of every package the lockfiles and manifests name,
not only the crypto ones, with the links between them and a note for each source that is not complete.

## Use it in CI

`qunoq ci` is `qunoq scan` with CI defaults. It fails on high or critical findings in first-party code and skips
`node_modules`, `target`, `dist` and `.git`.

The GitHub Action and the Docker image below need the first release, which is not published yet. Until then, install
from source in your CI job and run `qunoq ci .`.

### GitHub Actions

```yaml
name: Post-quantum scan
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # to upload SARIF to code scanning

jobs:
  qunoq:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: qunoq-hq/qunoq-scanner@v0
        with:
          fail-on: high          # critical, high, medium, low or never
```

The action fails the job when the policy fails, adds a summary to the job page, uploads SARIF so findings show
up under **Security → Code scanning** and in pull requests, and saves the HTML, SARIF, JSON and CBOM reports
as a `qunoq-report` artifact. Outputs: `grade`, `score`, `findings`, `blocking`, `sarif`.

### GitLab CI, Jenkins and others

See [examples/](examples/) for GitLab CI, Jenkins, Azure Pipelines and a generic shell script that works in
any CI system.

```yaml
# .gitlab-ci.yml
qunoq:
  image:
    name: ghcr.io/qunoq-hq/qunoq-scanner:latest
    entrypoint: [""]
  script:
    - qunoq ci . --sarif qunoq.sarif --html qunoq-report.html --cbom qunoq.cdx.json
  artifacts:
    when: always
    paths: [qunoq.sarif, qunoq-report.html, qunoq.cdx.json]
    expose_as: Qunoq report
```

## Policy file

Put a `qunoq.toml` at the root of the repository (`qunoq init` writes a starter file):

```toml
fail_on = "high"        # critical, high, medium, low or never
gate = "source"         # only first-party code can fail the build; "all" includes tests and vendored code
exclude = ["examples/**"]

[[allow]]
algorithm = "RSA"
path = "src/partner/**"
reason = "Partner API only accepts RSA signatures until its 2027 upgrade"
expires = "2027-06-30"
```

Allowed findings stay in every report (as suppressed results in SARIF) but never fail the build. When an
entry expires, its findings count again. See [docs/policy.md](docs/policy.md).

## Track results over time (optional)

By default nothing leaves your machine. If you have a [Qunoq](https://qunoq.com) account, you can send the
findings **metadata** from each CI run to see trends, ownership and remediation progress across repositories:

```bash
export QUNOQ_TOKEN=...            # from your Qunoq account settings
qunoq ci . --upload               # or, in GitHub Actions: with: qunoq-token: ${{ secrets.QUNOQ_TOKEN }}
```

What is sent: algorithm, family, purpose, rule id, library name, key size, quantum posture, file path, line
number, severity, a fingerprint, the grade, and the repository name, commit and branch from your CI system.
What is **never** sent: source code, code snippets, matched lines, file contents or file hashes. Add
`--redact-paths` to replace file paths with hashes. Run `qunoq upload report.json --dry-run` to see the exact
payload. A failed upload prints a warning and never changes the build result. Full field list:
[docs/upload.md](docs/upload.md).

## How grading works

Each finding has a severity from its algorithm, its use (key exchange, signatures, encryption, hashing) and how
exposed it is. The readiness score is `100 × e^(−penalty / 60)`, where critical findings weigh 12, high 6,
medium 2.5 and low 0.5. Findings in tests and examples don't count; vendored code weighs a quarter. Grades: A 90+, B 75+,
C 60+, D 40+, F below 40. These are the same grades as the free scan on qunoq.com. Endpoint grades start at
100 and subtract 25, 12 or 5 per high, medium or low issue. Details: [docs/scoring.md](docs/scoring.md).

## Limits

- Detection is static: pattern rules, manifest parsing, certificate parsing and binary metadata. It does not
  run your code, so crypto chosen at runtime from configuration can be missed. Rule fixtures and an accuracy
  corpus keep false positives down; please report the ones you find.
- Container images must be saved archives (`docker save`). Pulling from registries directly and zstd-compressed
  layers are not supported yet. RPM-based images report application findings but not OS packages yet.
- Network traffic capture (pcap) is not supported yet. `tls` and `ssh` cover live endpoints.

## Contributing

Bug reports, false-positive reports and new rules are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). To report
a security issue, see [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
