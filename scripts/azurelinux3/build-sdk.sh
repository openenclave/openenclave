#!/usr/bin/env bash
# Copyright (c) Open Enclave SDK contributors.
# Licensed under the MIT License.
set -euo pipefail

: "${OE_SOURCE:?Set OE_SOURCE to the OE checkout}" "${OE_OUTPUT:?Set OE_OUTPUT to an unused artifact directory}"
# shellcheck source=/dev/null
source /etc/os-release
if [[ $ID != azurelinux || ${VERSION_ID%%.*} != 3 || $(uname -m) != x86_64 || $EUID != 0 ]]; then
    echo 'Expected a disposable x86_64 Azure Linux 3 build environment running as root.' >&2
    exit 1
fi

OE_SOURCE=$(realpath -e -- "$OE_SOURCE")
export OE_SOURCE
output=$(realpath -m -- "$OE_OUTPUT")
cd -- "$OE_SOURCE"
[[ $(git rev-parse --show-toplevel) == "$PWD" ]]
if [[ -e $output && ( ! -d $output || -n $(ls -A -- "$output") ) ]]; then
    echo 'Output directory must be absent or empty.' >&2
    exit 1
fi
work=$(mktemp -d)
stage=''
trap 'rm -rf -- "$work"; if [[ -n $stage ]]; then rm -rf -- "$stage"; fi' EXIT

# OpenSSL's nested test/development dependencies are not used to build OE.
# Its two top-level checkouts, and every other required gitlink, must match HEAD.
git submodule status --recursive > "$work/modules"
awk '$2 ~ /^3rdparty\/openssl\/openssl(_3)?\// && /^-/ {next}
     /^[+U-]/ {print "Unexpected submodule state: " $2 > "/dev/stderr"; bad=1}
     END {exit bad}' "$work/modules"
git diff --quiet HEAD --ignore-submodules=untracked || { echo 'Tracked source changes found.' >&2; exit 1; }
git diff --cached --quiet HEAD || { echo 'Staged source changes found.' >&2; exit 1; }
commit=$(git rev-parse HEAD)
glibc=$(getconf GNU_LIBC_VERSION)
[[ $glibc =~ ^glibc\ ([0-9]+\.[0-9]+)$ ]] || { echo 'Unknown glibc version.' >&2; exit 1; }
glibc=${BASH_REMATCH[1]}

cd -- "$work"
bash "$OE_SOURCE/scripts/lvi-mitigation/install_lvi_mitigation_bindir" <<< yes
lvi=$work/lvi_mitigation_bin
for tool in as ld clang clang++; do test -x "$lvi/$tool"; done
export CC=clang CXX=clang++
cmake -S "$OE_SOURCE" -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
    -DCMAKE_INSTALL_PREFIX=/opt/openenclave -DCMAKE_INSTALL_LIBDIR=lib64 -DBUILD_TESTS=OFF \
    -DLVI_MITIGATION=ControlFlow -DLVI_MITIGATION_BINDIR="$lvi" -DGLIBC_VERSION="$glibc"
cmake --build build --parallel
(cd build && cpack -G RPM -B "$work/rpm")
shopt -s nullglob
rpms=("$work"/rpm/*.rpm)
(( ${#rpms[@]} == 1 )) || { echo "Expected one SDK RPM, got ${#rpms[@]}." >&2; exit 1; }
bash "$OE_SOURCE/scripts/azurelinux3/test-sdk.sh" "${rpms[0]}" "$lvi"

# Publish the verified set together, on the output filesystem.
mkdir -p -- "$(dirname -- "$output")"
stage=$(mktemp -d -- "${output}.XXXXXXXX")
cp -- "${rpms[0]}" "$stage/open-enclave-azl3.rpm"
(
    cd -- "$stage"
    sha256sum open-enclave-azl3.rpm > SHA256SUMS
    {
        printf 'commit=%s\nos=%s %s\narch=x86_64\nglibc=%s\n' "$commit" "$ID" "$VERSION_ID" "$glibc"
        printf 'build_type=RelWithDebInfo\nlvi=ControlFlow-GNU\n'
        rpm -qp --qf 'rpm=%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' open-enclave-azl3.rpm
        rpm -qf --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\n' \
            "$(command -v clang)" "$(command -v gcc)" "$(command -v cmake)" "$(command -v ninja)"
        (cd "$lvi" && sha256sum as ld)
        awk '{print $1, $2}' "$work/modules"
        cat SHA256SUMS
    } > provenance.txt
)
mv -T -- "$stage" "$output"
stage=''
cat "$output/SHA256SUMS"
