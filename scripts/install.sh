#!/usr/bin/env sh
# Install the qunoq scanner from GitHub Releases, verifying the SHA-256 checksum.
#   curl -fsSL https://raw.githubusercontent.com/qunoq-hq/qunoq-scanner/main/scripts/install.sh | sh
# Environment:
#   QUNOQ_VERSION      version to install, e.g. 0.1.0 (default: latest)
#   QUNOQ_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
set -eu

repo="qunoq-hq/qunoq-scanner"
version="${QUNOQ_VERSION:-latest}"
dir="${QUNOQ_INSTALL_DIR:-$HOME/.local/bin}"

os=$(uname -s)
arch=$(uname -m)
case "$os-$arch" in
  Linux-x86_64)               target=x86_64-unknown-linux-gnu ;;
  Linux-aarch64|Linux-arm64)  target=aarch64-unknown-linux-gnu ;;
  Darwin-x86_64)              target=x86_64-apple-darwin ;;
  Darwin-arm64)               target=aarch64-apple-darwin ;;
  *) echo "qunoq: no prebuilt binary for $os $arch. Install from source: cargo install --git https://github.com/$repo qunoq-cli" >&2; exit 1 ;;
esac

if [ "$version" = "latest" ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/v${version#v}"
fi
asset="qunoq-$target.tar.gz"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/$asset" "$base/$asset"
curl -fsSL --retry 3 -o "$tmp/$asset.sha256" "$base/$asset.sha256"

expected=$(cut -d' ' -f1 "$tmp/$asset.sha256")
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$asset" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$tmp/$asset" | cut -d' ' -f1)
fi
if [ "$expected" != "$actual" ]; then
  echo "qunoq: checksum mismatch for $asset; not installing" >&2
  exit 1
fi

mkdir -p "$dir"
tar -xzf "$tmp/$asset" -C "$tmp"
install -m 0755 "$tmp/qunoq" "$dir/qunoq"
echo "Installed $("$dir/qunoq" --version) to $dir/qunoq"
case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH to run qunoq from anywhere." ;; esac
