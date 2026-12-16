#!/bin/sh
# Copyright (c) Open Enclave SDK contributors.
# Licensed under the MIT License.

set -eu

# Emit the PSW and DCAP table cells only if both installed RPM queries succeed.
installed_version() {
    value=$(rpm -q --queryformat '%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' "$1") || {
        echo "Cannot query installed RPM: $1" >&2
        return 1
    }
    case "$value" in
        ''|*[!a-zA-Z0-9._+:~^-]*) echo "Invalid installed RPM version for $1: $value" >&2; return 1 ;;
    esac
    printf '%s\n' "$value"
}

psw=$(installed_version libsgx-enclave-common) || exit 1
dcap=$(installed_version libsgx-dcap-ql) || exit 1
printf '%s | %s\n' "$psw" "$dcap"