#!/bin/sh
# Copyright (c) Open Enclave SDK contributors.
# Licensed under the MIT License.
# shellcheck disable=SC1091 # Helper is sourced relative to the test's own directory.

set -eu
cd "$(dirname "$0")"

# Use distinct fixture versions to catch swapped columns or a lost RPM release.
rpm() {
    case "$4" in
        libsgx-enclave-common) version='2:9.8-7.test' ;;
        libsgx-dcap-ql) version='1.2-3.test' ;;
        *) return 1 ;;
    esac
    if [ "$4" = "${missing:-}" ]; then
        echo "package $4 is not installed"
        return 1
    fi
    printf '%s\n' "$version"
}

actual=$(. ./azl3-preview-versions.sh)
[ "$actual" = '2:9.8-7.test | 1.2-3.test' ]
for missing in libsgx-enclave-common libsgx-dcap-ql; do
    if actual=$(. ./azl3-preview-versions.sh); then
        echo "Unexpected success without $missing" >&2
        exit 1
    fi
    [ -z "$actual" ]
done