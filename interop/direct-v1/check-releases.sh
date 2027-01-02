#!/bin/sh
# Copyright (c) 2026 ToppyMicroServices OÜ
# SPDX-License-Identifier: Apache-2.0
set -eu

cd "$(dirname "$0")/../.."
export GOWORK=off
go test -mod=readonly -race -count=1 -v ./interop/direct-v1
go test -mod=readonly -race -count=1 ./pkg/production -run '^TestV1ExporterFromPeer$'

# Run the candidate's frozen inputs on each published source tree. Never
# change the dependency graph or rewrite a file in the working checkout.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for commit in \
    66cea5dd33dd805ea3066c59db6a8ebc352aa290 \
    c7a30041882853a6642804a176f00591a5b6b6e8
do
    echo "Checking $commit"
    dir=$tmp/$commit
    git archive --format=tar -o "$tmp/tree.tar" "$commit"
    mkdir "$dir"
    tar -xf "$tmp/tree.tar" -C "$dir"
    fixture=$dir/interop/direct-v1
    mkdir "$fixture"
    cp interop/direct-v1/binding.json "$fixture/"
    module=$(awk '$1 == "module" { print $2; exit }' "$dir/go.mod")
    sed "s|github.com/ToppyMicroServices/agents-secure-binding/v2/|$module/|g" \
        interop/direct-v1/binding_test.go > "$fixture/binding_test.go"
    (cd "$dir" && go test -mod=readonly -race -count=1 -v ./interop/direct-v1)
done
