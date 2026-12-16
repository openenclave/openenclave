#!/usr/bin/env bash
# Copyright (c) Open Enclave SDK contributors.
# Licensed under the MIT License.
set -euo pipefail

: "${OE_SOURCE:?Set OE_SOURCE to the matching OE checkout}"
rpm_file=$(realpath -e -- "${1:?Specify the SDK RPM}")
lvi=$(realpath -e -- "${2:?Specify the installed LVI wrapper directory}")
src=$(realpath -e -- "$OE_SOURCE")
# shellcheck source=/dev/null
source /etc/os-release
[[ $ID == azurelinux && ${VERSION_ID%%.*} == 3 && $(uname -m) == x86_64 && $EUID == 0 ]]
sdk=/opt/openenclave
config=$sdk/lib64/openenclave/cmake
sample=$sdk/share/openenclave/samples/helloworld
if [[ -e $sdk || -L $sdk ]] || rpm -q open-enclave >/dev/null 2>&1; then
    echo 'Use a fresh environment with no SDK already installed.' >&2
    exit 1
fi
[[ $(rpm -qp --qf '%{NAME}.%{ARCH}' "$rpm_file") == open-enclave.x86_64 ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd -- "$work"
rpm -ivh "$rpm_file"
rpm -V open-enclave
export LD_LIBRARY_PATH="$sdk/lib64:$sdk/lib64/openenclave${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
for path in "$config/openenclave-config.cmake" "$config/openenclave-lvi-mitigation-config.cmake" \
    "$sample/CMakeLists.txt" "$sdk/bin/oeedger8r" "$sdk/bin/oesign"; do
    [[ $(rpm -qf --qf '%{NAME}' "$path") == open-enclave ]]
done

glibc=$(getconf GNU_LIBC_VERSION)
[[ $glibc =~ ^glibc\ ([0-9]+\.[0-9]+)$ ]] || { echo 'Unknown glibc version.' >&2; exit 1; }
glibc=${BASH_REMATCH[1]}
export CC=clang CXX=clang++
for crypto in mbedtls openssl_3; do
    cmake -S "$sample" -B "$crypto" -G Ninja -DOpenEnclave_DIR="$config" \
        -DOpenEnclave-LVI-Mitigation_DIR="$config" -DGLIBC_VERSION="$glibc" \
        -DLVI_MITIGATION=ControlFlow -DLVI_MITIGATION_BINDIR="$lvi" -DOE_CRYPTO_LIB="$crypto"
    cmake --build "$crypto" --target simulate | tee "$crypto.log"
    grep -Fxq 'Enclave called into host to print: Hello World!' "$crypto.log"
done
OpenEnclave_DIR="$config" bash "$src/tests/libcxx/consumer/run.sh" "$sdk" "$work/consumer"
rpm -V open-enclave
