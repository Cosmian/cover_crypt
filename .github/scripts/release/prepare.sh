#!/usr/bin/env bash
set -euo pipefail

python3 .github/scripts/release/version.py prepare
if [[ "$OLD_VERSION" != "$NEW_VERSION" ]]; then
  cargo update --workspace
fi
