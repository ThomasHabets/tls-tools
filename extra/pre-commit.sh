#!/usr/bin/env bash
set -ueo pipefail
ROOT_DIR="$(pwd)"
exec tickbox --dir "$ROOT_DIR/tickbox/pre-commit/" --cwd "$ROOT_DIR"
