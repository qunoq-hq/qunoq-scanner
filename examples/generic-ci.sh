#!/usr/bin/env sh
# Works in any CI system with sh and curl: CircleCI, Bitbucket Pipelines, Buildkite, Drone, TeamCity, ...
set -eu

# Install a pinned version into ./.qunoq (checksum verified).
QUNOQ_VERSION=0.1.0 QUNOQ_INSTALL_DIR="$PWD/.qunoq" \
  sh -c "$(curl -fsSL https://raw.githubusercontent.com/qunoq-hq/qunoq-scanner/main/scripts/install.sh)"

# Exit code: 0 passed, 1 policy failed, 2 could not scan.
./.qunoq/qunoq ci . \
  --exclude '.qunoq/**' \
  --sarif qunoq.sarif \
  --html qunoq-report.html \
  --cbom qunoq.cdx.json \
  --markdown qunoq-summary.md
# Add --upload (with QUNOQ_TOKEN set) to send findings metadata to your Qunoq account.
