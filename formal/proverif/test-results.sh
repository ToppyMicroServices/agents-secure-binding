#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu

cd "$(dirname "$0")"
reject() {
    if sh check-results.sh "$model" > /dev/null; then
        echo "$model accepted $1" >&2
        exit 1
    fi
}

for model in binding_acceptance human_ingress_acceptance; do
    file=$model.expected
    sh check-results.sh "$model" < "$file"
    sed '1d' "$file" | reject 'a missing secrecy query'
    sed '$d' "$file" | reject 'a missing injective query'
    # Same count, different meaning. Replace the last query with its predecessor.
    sed '$d' "$file" | awk '{print} END {print}' | reject 'a duplicate'
    sed 's/is true\.$/is false./' "$file" | reject 'a failed proof'
    sed 's/is true\.$/cannot be proved./' "$file" | reject 'an incomplete proof'
    sed 's/grant_digest/other_digest/g' "$file" | reject 'changed event arguments'
    reject 'no output' < /dev/null
done
