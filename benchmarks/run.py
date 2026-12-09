#!/usr/bin/env python3
"""Real-world accuracy benchmark.

Clones each repository in repos.txt at its pinned commit, scans it with a local qunoq build, and prints the grade,
finding counts and timing. With --check, compares the results to expected.json and exits 1 on any change, so a
rule change that adds or removes findings in real code is noticed and reviewed.

    cargo build --release
    python3 benchmarks/run.py                 # table
    python3 benchmarks/run.py --check         # compare with expected.json
    python3 benchmarks/run.py --update        # accept the current results as expected

Needs git and network access for the first run; clones are cached in benchmarks/.repos (git-ignored).
"""

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CACHE = os.path.join(HERE, ".repos")
EXPECTED = os.path.join(HERE, "expected.json")


def repos():
    with open(os.path.join(HERE, "repos.txt")) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                name, sha = line.split()
                yield name, sha


def checkout(name, sha):
    path = os.path.join(CACHE, name.replace("/", "_"))
    if os.path.isdir(path):
        head = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        if head == sha:
            return path
    os.makedirs(path, exist_ok=True)
    git = lambda *a: subprocess.run(["git", "-C", path, *a], check=True, capture_output=True)
    git("init", "-q")
    subprocess.run(["git", "-C", path, "remote", "remove", "origin"], capture_output=True)
    git("remote", "add", "origin", f"https://github.com/{name}.git")
    git("fetch", "-q", "--depth", "1", "origin", sha)
    git("checkout", "-q", "--force", "FETCH_HEAD")
    return path


def scan(binary, path):
    start = time.time()
    out = subprocess.run([binary, "scan", path, "--format", "report-data", "--no-color"], capture_output=True, text=True)
    elapsed = time.time() - start
    if not out.stdout.lstrip().startswith("{"):
        sys.exit(f"scan failed for {path}:\n{out.stderr}")
    data = json.loads(out.stdout)
    first_party = [f for f in data["findings"] if f["pathKind"] == "source"]
    return {
        "grade": data["grade"],
        "score": data["score"],
        "findings": len(data["findings"]),
        "first_party": len(first_party),
        "first_party_rules": dict(Counter(f["ruleId"] for f in first_party).most_common()),
    }, elapsed, data["filesScanned"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(ROOT, "target", "release", "qunoq"))
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--update", action="store_true")
    args = ap.parse_args()

    results, total = {}, 0.0
    print(f"{'repository':34} grade score  findings  first-party  files    time")
    for name, sha in repos():
        r, elapsed, files = scan(args.bin, checkout(name, sha))
        results[name] = r
        total += elapsed
        print(f"{name:34} {r['grade']:>5} {r['score']:>5}  {r['findings']:>8}  {r['first_party']:>11}  {files:>5}  {elapsed:5.2f}s")
    print(f"{'total':34} {'':>5} {'':>5}  {'':>8}  {'':>11}  {'':>5}  {total:5.2f}s")

    if args.update:
        with open(EXPECTED, "w") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"wrote {os.path.relpath(EXPECTED, ROOT)}")
    elif args.check:
        expected = json.load(open(EXPECTED))
        changed = [n for n in results if results[n] != expected.get(n)]
        for n in changed:
            print(f"\nchanged: {n}\n  expected {expected.get(n)}\n  got      {results[n]}")
        if changed:
            sys.exit("\nResults changed. Review the findings, then run with --update if the change is right.")
        print("\nall results match expected.json")


if __name__ == "__main__":
    main()
