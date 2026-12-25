#!/usr/bin/env bash
set -ueo pipefail
if [[ "${NODIFF:-}" = "true" ]]; then
        ln -s "$(pwd)" "$TICKBOX_TEMPDIR/work"
        exit 0
fi
mkdir "$TICKBOX_TEMPDIR/work"
git checkout-index --all --prefix="$TICKBOX_TEMPDIR/work/"
