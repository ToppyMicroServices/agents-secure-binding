#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu

base_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
jar=${TLA2TOOLS_JAR:-}
java_bin=${JAVA_BIN:-java}
if [ ! -f "$jar" ]; then
    echo "TLA2TOOLS_JAR must name a verified tla2tools.jar." >&2
    exit 2
fi
case "$jar" in /*) ;; *) jar=$PWD/$jar ;; esac
case "$java_bin" in /*) ;; */*) java_bin=$PWD/$java_bin ;; esac

# SANY, trace files and TLC's checkpoint cleanup must be private to each run.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

check() (
    model=$1
    mkdir "$work/$model"
    cd "$work/$model"
    cp "$base_dir/$model.tla" "$base_dir/$model.cfg" .
    # One top-level *Invariant definition per obligation in these models.
    awk '/^[[:alnum:]_]+Invariant[[:space:]]*==/ {print $1}' "$model.tla" | sort > defined
    awk '$1 == "INVARIANT" {print $2}' "$model.cfg" | sort > enabled
    diff -u defined enabled
    if [ "$(wc -l < enabled)" -ne "$2" ]; then
        echo "$model: expected $2 enabled invariants" >&2
        exit 1
    fi
    "$java_bin" -cp "$jar" tla2sany.SANY "$model.tla"
    "$java_bin" -XX:+UseParallelGC -cp "$jar" tlc2.TLC -workers 1 \
        -config "$model.cfg" "$model.tla" > tlc.log 2>&1 || {
        cat tlc.log
        exit 1
    }
    cat tlc.log
    grep -Fq 'Model checking completed. No error has been found.' tlc.log
    grep -Fq " $3 distinct states found, 0 states left on queue." tlc.log
)

case ${1:-durable} in
    durable) check DurableGate 11 1555674 ;;
    human)
        check HumanIngressCommitRetry 9 165185
        check HumanRelayDispatch 10 168100
        ;;
    *) echo "usage: $0 [durable|human]" >&2; exit 2 ;;
esac
