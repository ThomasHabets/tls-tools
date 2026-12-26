#!/usr/bin/env bash
set -ueo pipefail
cd "$TICKBOX_TEMPDIR/work"
export CARGO_TARGET_DIR="$TICKBOX_CWD/target/${TICKBOX_BRANCH}.build"

for features in "" async rayon async,rayon; do
    echo "Building with features: ${features:-none}"
    cargo build --locked --no-default-features --features "$features"
done
