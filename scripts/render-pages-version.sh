#!/usr/bin/env bash
# Render the website's version token from the authoritative Cargo package version.
set -Eeuo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <Cargo.toml> <index.html>" >&2
  exit 2
fi

CARGO_TOML="$1"
INDEX_HTML="$2"

if [[ ! -f "${CARGO_TOML}" ]]; then
  echo "Cargo manifest not found: ${CARGO_TOML}" >&2
  exit 1
fi
if [[ ! -f "${INDEX_HTML}" ]]; then
  echo "Pages index not found: ${INDEX_HTML}" >&2
  exit 1
fi

VERSION="$(
  awk '
    /^\[package\]$/ { in_package = 1; next }
    /^\[/ { in_package = 0 }
    in_package && $1 == "version" && $2 == "=" {
      gsub(/"/, "", $3)
      print $3
      exit
    }
  ' "${CARGO_TOML}"
)"

if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected a stable MAJOR.MINOR.PATCH package version in ${CARGO_TOML}; got '${VERSION:-<empty>}'." >&2
  exit 1
fi

TOKEN='@@STREAMCRACK_VERSION@@'
if ! grep -Fq "${TOKEN}" "${INDEX_HTML}"; then
  echo "Version token is missing from ${INDEX_HTML}; refusing to publish a stale page." >&2
  exit 1
fi

sed -i "s/${TOKEN}/${VERSION}/g" "${INDEX_HTML}"
if grep -Fq "${TOKEN}" "${INDEX_HTML}"; then
  echo "Not all website version tokens were rendered." >&2
  exit 1
fi

echo "Rendered StreamCrack website version: ${VERSION}"
