#!/usr/bin/env bash
set -euo pipefail

python3 .github/scripts/release/version.py verify
cargo test --lib --all-features --locked
cargo publish --all-features --locked --allow-dirty --dry-run
