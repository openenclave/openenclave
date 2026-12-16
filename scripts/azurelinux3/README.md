# Build and validate the Azure Linux 3 SDK RPM

Run as root in a disposable **x86_64 Azure Linux 3** build environment with
no previous SDK installation. The installed-package check leaves the RPM
installed. No SGX device is required; simulation does not validate attestation
or hardware security. Use an isolated `/tmp`: OE's LVI installer downloads
Intel's assembler/linker with `wget` and extracts them there.

Provide OE's Linux build prerequisites, including GCC/G++, Clang/Clang++,
CMake, Ninja, RPM build tools, OpenSSL and the SGX runtime/development
dependencies. Allow network access for the LVI installer and CMake downloads.
Use a pinned checkout without tracked changes. From its root, initialize the
build dependencies (OpenSSL's nested development modules are optional):

```bash
git submodule update --init --recursive -- . ':(exclude)3rdparty/openssl/openssl' ':(exclude)3rdparty/openssl/openssl_3'
git submodule update --init -- 3rdparty/openssl/openssl 3rdparty/openssl/openssl_3
OE_SOURCE="$PWD" OE_OUTPUT=/tmp/oe-artifacts bash scripts/azurelinux3/build-sdk.sh
```

`OE_OUTPUT` must be absent or empty. The build uses OE's `ControlFlow` (GNU
mitigation) wrappers and the detected glibc version. Before publishing, it
installs the exact RPM, runs the installed mitigated Hello World with mbedTLS
and OpenSSL 3, then runs the standalone libc++ consumer's GCC/Clang, C++14/17,
and O2/O3 simulation matrix. Only a passing run publishes the RPM,
`SHA256SUMS`, and `provenance.txt`. Verify with `sha256sum -c SHA256SUMS` from
the output directory. The checksums identify artifacts; they are not signatures.

To repeat just the tests in a fresh environment, set `OE_SOURCE` to the
matching checkout and invoke `bash scripts/azurelinux3/test-sdk.sh` with the
RPM path and a directory created by OE's LVI wrapper installer, in that order.
