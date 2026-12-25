#!/usr/bin/env bash
set -euo pipefail
tag="$(git describe --tags --exact-match HEAD)"
exec git push --atomic origin HEAD:refs/heads/main "refs/tags/$tag"
