# Security policy

## Reporting a vulnerability

Please report security issues privately, not in public issues:

- Use GitHub's **Report a vulnerability** button on the Security tab of this repository, or
- email **security@qunoq.com**.

Include the version (`qunoq --version`), what you ran, and what happened. We aim to acknowledge reports within
3 business days and to ship a fix or mitigation for confirmed high-severity issues within 30 days. We are happy
to credit you in the release notes.

## Supported versions

Security fixes go into the latest release. Please upgrade before reporting.

## What counts

In scope, for example:

- Reading or writing files outside the scanned directory or the image unpack directory (path traversal,
  symlink tricks in archives).
- Running code from a scanned repository, binary or image. The scanner must never execute what it scans.
- Leaking source code, snippets or file contents in `--upload` payloads beyond what docs/upload.md lists.
- Crashes or hangs caused by crafted input (archives, certificates, binaries, very long lines).
- Sending the API token anywhere other than the configured API URL.

Out of scope: a missed detection or a false positive (please open a normal issue), and findings that require
an attacker who already controls the machine running the scanner.

## How the scanner handles your data

- `qunoq scan` works offline. It reads files and never executes them.
- Container images are unpacked into a temporary directory, which is deleted afterwards. Archive paths that
  would escape that directory are refused, and unpacking stops past 8 GiB.
- `qunoq tls` and `qunoq ssh` make ordinary client connections and never authenticate.
- Nothing is uploaded unless you pass `--upload` (or run `qunoq upload`) and set `QUNOQ_TOKEN`. The token is
  sent only to the API URL, only over HTTPS (plain HTTP is accepted only for localhost), and is never written
  to disk or to reports.
