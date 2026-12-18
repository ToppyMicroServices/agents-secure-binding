#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu

base_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
case ${1:-core} in
    core) model=binding_acceptance ;;
    human) model=human_ingress_acceptance ;;
    *) echo "usage: $0 [core|human]" >&2; exit 2 ;;
esac

if command -v proverif >/dev/null 2>&1; then
    set -- proverif
elif command -v opam >/dev/null 2>&1; then
    set -- opam exec -- proverif
else
    echo "ProVerif 2.05 is required." >&2
    exit 127
fi

output=$("$@" "$base_dir/$model.pv" 2>&1) || {
    printf '%s\n' "$output" >&2
    exit 1
}
printf '%s\n' "$output"
printf '%s\n' "$output" | sh "$base_dir/check-results.sh" "$model"
