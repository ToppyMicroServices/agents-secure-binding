#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu

base_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
case $1 in
    binding_acceptance) count=5 ;;
    human_ingress_acceptance) count=6 ;;
    *) exit 2 ;;
esac

# Match ProVerif 2.05's full ordered queries, including the arguments of
# each event. Counting successful results alone allows duplicate obligations.
expected=$base_dir/$1.expected
if [ "$(grep -c '^RESULT .* is true\.$' "$expected")" -ne "$count" ] ||
   [ "$(wc -l < "$expected")" -ne "$count" ]; then
    echo "$1: expected $count proved queries in the reference list" >&2
    exit 1
fi
results=$(grep '^RESULT' || true)
printf '%s\n' "$results" | diff -u "$expected" -
