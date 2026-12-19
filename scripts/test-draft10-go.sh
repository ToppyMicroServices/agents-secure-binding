#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0

# Run only the mapped cases and related controls. The checker rejects
# skips and requires each named subtest, its parent and its package.
set -eu
cd "$(dirname "$0")/.."
evidence=$(mktemp)
trap 'rm -f "$evidence"' EXIT
rc=0
GOWORK=off go test -mod=readonly -race -count=1 -json \
    -run '^(TestDraft10.*|TestVerifySessionIdentityJWTV2(AttestationAndReplayOrder|ConfiguredVerifierRequiresBinder|CommitExpiry))$' \
    ./pkg/clients ./pkg/atls/ea ./pkg/production ./pkg/agtp \
    ./pkg/taskcoord/asbbinding ./examples/a2a-multiprocess > "$evidence" || rc=$?
if [ "$rc" -ne 0 ]; then
    cat "$evidence" >&2
fi
python3 scripts/check-draft10-go.py "$evidence" --go-exit "$rc"
