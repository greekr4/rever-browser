#!/bin/sh
# Recreate vendor/: crates.io sources plus our patches, which the workspace
# Cargo.toml's [patch.crates-io] points at. Run once after cloning, and again
# whenever a file under patches/ changes.
#   patches/<crate>@<version>.patch  →  vendor/<crate>
# Each archive must match its sha256 in patches/SHA256SUMS before it is extracted.
set -e
cd "$(dirname "$0")/.."
mkdir -p vendor
for patch in patches/*@*.patch; do
  spec=$(basename "$patch" .patch)
  name=${spec%@*}
  version=${spec#*@}
  rm -rf "vendor/$name" "vendor/$name-$version"
  crate="$name-$version.crate"
  want=$(awk -v f="$crate" '$2 == f { print $1 }' patches/SHA256SUMS)
  if [ -z "$want" ]; then
    echo "no sha256 for $crate in patches/SHA256SUMS" >&2
    exit 1
  fi
  curl -sSfL "https://static.crates.io/crates/$name/$crate" -o "vendor/$crate"
  got=$(shasum -a 256 "vendor/$crate" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    echo "sha256 mismatch for $crate: expected $want, got $got" >&2
    rm -f "vendor/$crate"
    exit 1
  fi
  tar -xzf "vendor/$crate" -C vendor
  rm "vendor/$crate"
  mv "vendor/$name-$version" "vendor/$name"
  patch -s -d "vendor/$name" -p1 < "$patch"
  echo "patched $name $version"
done
