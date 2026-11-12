#!/usr/bin/env sh
# install_hooks.sh — Activate repository-managed git hooks (.githooks/).
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
chmod +x "$REPO_ROOT/.githooks/pre-commit" "$REPO_ROOT/scripts/verify_clean.py"
git -C "$REPO_ROOT" config core.hooksPath .githooks
echo "Installed git hooks path: .githooks (pre-commit -> scripts/verify_clean.py)"
