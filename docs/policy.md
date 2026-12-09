# Policy file: qunoq.toml

`qunoq scan` and `qunoq ci` read `qunoq.toml` from the scanned directory, or the file passed with `--policy`.
Run `qunoq init` to write a starter file. Unknown keys are an error, so typos do not silently weaken a gate.

| Key | Default | Meaning |
|---|---|---|
| `fail_on` | `"high"` | Exit with code 1 when a finding is at or above this severity: `critical`, `high`, `medium`, `low` or `never`. Without a policy file, `qunoq scan` never fails and `qunoq ci` fails on `high`. |
| `gate` | `"source"` | `"source"`: only first-party code can fail the build. Findings in tests, examples and vendored code (`node_modules/`, `vendor/`, `third_party/`, `site-packages/`, folders named like `lib-1.2.3/`, ...) are still reported. `"all"`: every finding counts. |
| `exclude` | `[]` | Gitignore-style globs to skip, in addition to `.gitignore`. |
| `[[allow]]` | none | Accepted findings. See below. |

Command-line flags win over the file: `--fail-on`, `--gate-all-paths`, `--exclude`.

## Allow entries

```toml
[[allow]]
algorithm = "RSA"              # matches the algorithm name, its prefix (RSA-2048) or its family
rule = "go-keygen-rsa"         # optional: one rule id (see `qunoq rules`)
path = "src/partner/**"        # optional: glob on the file path
reason = "Partner API only accepts RSA signatures until its 2027 upgrade"   # required
expires = "2027-06-30"         # optional: after this date the entry stops applying
```

An entry needs `reason` and at least one of `algorithm`, `rule` or `path`; all the fields it sets must match.
Allowed findings never fail the build, do not count toward the grade, and still appear in reports: as
"Accepted by policy" in HTML, under `suppressed` in JSON, and as suppressed results (with the reason) in SARIF,
so GitHub code scanning shows them as dismissed rather than hiding them.

Give every entry an `expires` date. When it passes, the findings come back and the build fails again, which
is the reminder to revisit the decision.
