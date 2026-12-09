# Contributing

Thanks for helping make the move to post-quantum cryptography easier to see and plan.

## Ways to help

- **Report a false positive or a miss.** Open an issue with the smallest code sample that shows it, the rule id
  from the output (`rule_id` in JSON, `ruleId` in SARIF), and what you expected. False-positive reports are as
  valuable as new rules.
- **Add or improve a rule.** See below.
- **Improve docs and examples**, especially CI examples for systems we do not cover yet.

Please do not paste proprietary code, secrets or private keys into issues.

## Development setup

You need Rust 1.80 or later (`rustup` installs the version in `rust-toolchain.toml`).

```bash
cargo build
cargo test --workspace          # unit tests, rule fixtures, accuracy corpus, CBOM schema
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
./target/debug/qunoq scan corpus
```

Before changing a rule, run the real-world benchmark (17 public repositories at pinned commits). It fails if
findings in real code change, so you can review the difference:

```bash
cargo build --release && python3 benchmarks/run.py --check
```

### The HTML report

The HTML report lives in `ui/`: a small React app built with Tailwind CSS and [shadcn/ui](https://ui.shadcn.com).
`npm run build` bundles it into one self-contained file, `crates/qunoq-cli/assets/report.html`, which the CLI
embeds and fills with the scan data. Reports work offline and make no network requests. You need Node 20 or later.

```bash
cd ui
npm install
cargo build && npm run samples   # sample data from your local build
npm run dev                      # http://localhost:5173 (add ?sample=endpoints for the TLS/SSH view)
npm run build                    # rebuild the embedded report.html; commit it with your change
```

CI fails if `report.html` is out of date with `ui/`. Rust contributors who don't touch `ui/` don't need Node.

The workspace has four crates:

| Crate | What it does |
|---|---|
| `crates/qunoq-rules` | Rule packs (YAML), the library catalog, remediation texts, algorithm knowledge |
| `crates/qunoq-engine` | File walking, detection, manifest/certificate/binary/OS-package parsing, container images, scoring, exports (JSON, SARIF, CBOM, CSV) |
| `crates/qunoq-probe` | Read-only TLS and SSH endpoint probes |
| `crates/qunoq-cli` | The `qunoq` command, policy file, terminal/Markdown/HTML output, opt-in upload |
| `ui` | The HTML report: React, Tailwind and shadcn/ui, built into one file the CLI embeds |

## Adding a source-code rule

Rules live in `crates/qunoq-rules/code_patterns_extended.yaml`. Each rule needs:

1. A unique `id` such as `py-rsa-keygen` (language prefix, then what it detects).
2. `title`, `category: code_pattern`, `algorithm`, `severity`, `confidence`, `posture`, `primitive`, `usage`,
   `languages`, `patterns` (Rust regex syntax), `file_patterns`, `refs`, and a `remediation_id` that exists in
   `remediation.yaml`. Copy a nearby rule for the same language as a starting point.
3. **At least two positive and two negative fixtures** in `crates/qunoq-rules/fixtures/<id>/positive/` and
   `.../negative/`. Positive files must match; negative files must not. Good negatives are the near-misses
   that a careless pattern would catch: comments, strings in docs, similarly named APIs.

`cargo test -p qunoq-rules` checks every rule against its fixtures, checks that rule ids are unique, and
checks that each rule runs within a time budget on very long lines.

Then run the scanner over a few real open-source projects that use the API you are detecting and look at the
results. A rule that is right on fixtures but noisy on real code will be sent back.

## Adding a library to the catalog

Add an entry to `crates/qunoq-rules/libs.yaml` with the package name exactly as it appears in that ecosystem's
manifest. The header of the file explains each field. Cite the library's own docs in `refs`.

## Pull requests

- Keep each pull request to one change, with tests.
- Run `cargo fmt`, `cargo clippy` and `cargo test --workspace` before pushing. CI runs the same checks.
- Write user-facing text (rule recommendations, CLI messages, docs) in plain US English. Say what to do, not
  just what is wrong.
- By contributing, you agree that your contribution is licensed under the Apache License 2.0.
