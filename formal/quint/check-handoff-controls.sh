#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
# One change per fresh copy. A parse error or a missing test is not a kill.
set -eu
dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
spec="$dir/KVHandoff.qnt"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
copy="$work/KVHandoff.qnt"

quint test "$spec" --backend=typescript

check_control() {
    sed "$2" "$spec" > "$copy"
    if quint test "$copy" --backend=typescript --match="$1" > "$work/log" 2>&1 ||
       ! grep -Fq "$1 failed" "$work/log" ||
       ! grep -Fq 'QNT508' "$work/log"; then
        cat "$work/log" >&2
        echo "Expected assertion failure in $1 for $2" >&2
        exit 1
    fi
    echo "Detected by $1: $2"
}

check_control strictTest 's/lost and s.optIn and/lost and/'
check_control scopeTest 's/and p == expected(c) and/and/'
check_control drainTest 's/"prepared" and s.worker == 0 and fresh/"prepared" and fresh/'
check_control windowTest 's/t >= s.window/t > s.window/'
check_control noRenewalTest 's/deadline: earlier(s.deadline, cap(c))/deadline: cap(c)/'
check_control purgeSourceTest 's/c == 0 or c == 1 or (s.generation/c == 0 or (s.generation/'
check_control authorizationTest 's/s.phase == "hold" and authorized/s.phase == "hold"/'
check_control targetLossTest 's/s.phase == "prepared" or s.phase == "target"/s.phase == "target"/'
check_control requestTest 's/and not(s.spent.contains(c)) and/and/'
check_control purgeSourceTest 's/matched and g == s.generation/matched/'
