# Uploading results to Qunoq

Uploading is **off by default**. It happens only when you pass `--upload` to `qunoq scan`, `qunoq ci`,
`qunoq tls` or `qunoq ssh` (or run `qunoq upload <report.json>`) **and** the `QUNOQ_TOKEN` environment variable
holds an API token from your Qunoq account. In the GitHub Action, it happens only when the `qunoq-token` input
is set.

The payload is built from an allow-list: fields not listed here are never sent. To see the exact payload for a
scan without sending anything:

```bash
qunoq scan . --format json > report.json
qunoq upload report.json --dry-run
```

## Request

`POST {QUNOQ_API_URL}/v1/ingest/scans` with `Authorization: Bearer <token>` and a JSON body. The default API URL
is `https://api.qunoq.com`. Tokens are only sent over HTTPS (plain HTTP is allowed only to localhost for testing).
If the upload fails, `qunoq` prints a warning and the exit code still reflects only the scan and policy.

## Fields sent for a code, binary or image scan

| Field | Example | Notes |
|---|---|---|
| `schema` | `qunoq.scan-metadata/v1` | Payload version |
| `scanner.name`, `scanner.version` | `qunoq-scanner`, `0.1.0` | |
| `kind` | `directory`, `file`, `container image` | |
| `image` | `myapp:1.4` | Image tag, if the archive records one |
| `source.ci` | `github-actions` | Detected CI system, or `local` |
| `source.name` | `acme/payments` | Repository from CI variables (`GITHUB_REPOSITORY`, `CI_PROJECT_PATH`, ...), else the folder name. Override with `QUNOQ_PROJECT`. |
| `source.commit`, `source.branch` | | From CI variables, else read from `.git` |
| `source.run_url` | | Link to the CI run, when the CI system provides one |
| `scanned_at` | ISO 8601 time | |
| `summary.grade`, `summary.score`, `summary.counts`, `summary.files_scanned`, `summary.assets` | `C`, `68`, ... | |
| `gate` | `{ "fail_on": "high", "blocking": 3, ... }` | Policy result |
| `assets[].fingerprint` | `adaf4eb66e7d359f` | Hash of rule id, path, algorithm and occurrence number. Stable across scans; contains no code. |
| `assets[].rule_id`, `asset_type`, `algorithm`, `family`, `purpose`, `library`, `key_size`, `quantum_posture`, `confidence` | `go-keygen-rsa`, `RSA-2048`, ... | |
| `assets[].path`, `assets[].line` | `src/tls/client.go`, `42` | With `--redact-paths`, the path is replaced by `sha256:<16 hex chars>` |
| `assets[].path_kind` | `source`, `test`, `vendor` | |
| `findings[].asset`, `severity`, `score`, `suppressed` | | `asset` is the fingerprint above |

## Never sent

Source code, code snippets, matched lines (`evidence`), recommendations text, file contents, file hashes,
environment variables other than the CI variables named above, and the token itself (except in the
`Authorization` header).

## Fields sent for `qunoq tls` and `qunoq ssh`

The endpoint results as shown by `--format json`: host, port, resolved address, protocol versions, cipher, key
exchange group, whether post-quantum hybrid key exchange is supported, certificate subject, issuer, key type,
signature algorithm and expiry, HSTS, SSH banner and algorithm lists, issues and grade.
