# Real-world benchmark

Seventeen public repositories, pinned to exact commits, scanned with a local build. Some barely use
cryptography (ripgrep, Express, Flask, Spring PetClinic), so any first-party finding there is suspect. Others
use it heavily (JWT and SSH libraries, a certificate authority, a post-quantum library), so findings must be
real and correctly classified.

```bash
cargo build --release
python3 benchmarks/run.py --check
```

`expected.json` holds the accepted results: grade, score, finding counts and which rules fire in first-party
code. `--check` fails on any change, so a rule change that adds or removes findings in real code gets reviewed
before it ships. After reviewing a change, accept it with `--update`.

Every first-party finding in `expected.json` was reviewed by hand. When a finding turns out to be wrong, fix
the rule, add the case as a negative fixture or unit test, and update the expected results.
