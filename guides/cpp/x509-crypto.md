<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify a certificate with its issuer key

The issuer signs the encoded certificate body (`TBSCertificate`).
Both certificate views point into the arrays loaded from disk. Keep
both arrays alive and unchanged throughout verification. This test
uses the synthetic RSA pair in `tests/vectors/twic/synthetic/nexgen`. The issuer
file supplies a public key for this check. A trust decision also requires
a [valid path](/cpp/x509-path/), acceptable usage and revocation evidence.

## Prepare the provider and test the result

Save as `verify.cpp`. The 16 frames bound nesting depth and the 32 OID
slots bound extension count. The RSA workspace accommodates keys up to
3072 bits. An EC issuer needs an EC workspace too. Serialize access to
shared scratch or allocate separate scratch for concurrent calls.

```cpp
#include <tiny_crypto/x509_validation.hpp>
#include <cstdio>

namespace x = tiny_crypto::x509;

static size_t load(const char* path, uint8_t (&data)[4096])
{
    FILE* f = std::fopen(path, "rb");
    if (!f) return 0;
    const size_t n = std::fread(data, 1, sizeof data, f);
    const bool complete = std::fgetc(f) == EOF && !std::ferror(f);
    std::fclose(f);
    return complete ? n : 0;
}

int main()
{
    uint8_t root[4096], leaf[4096];
    const size_t r = load("issuer.der", root);
    const size_t n = load("card.der", leaf);
    if (!r || !n) return 1;
    const x::limits bounds{4096,4096,1024,16};
    TC_TLV_frame frames[16];
    tiny_crypto::bytes oids[32];
    auto parser = x::make_workspace(frames, oids);
    x::certificate issuer{}, card{};
    TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(3072)];
    TC_RSA_workspace rsa{words, sizeof words / sizeof *words};
    x::native_workspace scratch{};
    scratch.rsa = &rsa;
    scratch.signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK;
    const auto provider = x::native_provider(scratch);
    if (x::read_certificate({root,r}, bounds, parser, issuer) != TC_OK) return 2;
    for (int changed = 0; changed <= 1; ++changed) {
        if (changed) leaf[n - 1] ^= 1;
        if (x::read_certificate({leaf,n}, bounds, parser, card) != TC_OK) return 3;
        size_t work = 2000000;
        const auto status = x::verify_signature(card, issuer.public_key, provider, work);
        if (status != (changed ? TC_X509_SIGNATURE_INVALID : TC_X509_SIGNATURE_VALID))
            return 4;
    }
    return 0;
}
```

## Run the positive and negative checks

From the library checkout, use a full build with RSA and the native provider.

```sh
cmake -S . -B build-cert -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_BUILD_TESTS=OFF -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build-cert
cmake --install build-cert --prefix "$PWD/build-cert/install"
c++ -std=c++11 -Ibuild-cert/install/include verify.cpp build-cert/install/lib/libtiny-crypto-c.a -o build-cert/verify
(cd tests/vectors/twic/synthetic/nexgen && ../../../../../build-cert/verify)
```

Exit codes 1, 2 and 3 identify a file read error, an issuer parse error
and a card parse error, respectively. Exit code 4 means a signature check
returned an unexpected result. Zero confirms that both certificates
parsed, the original signature verified and changing its last byte
caused verification to fail.

Treat `TC_X509_SIGNATURE_LIMIT` as an exhausted budget and
`TC_X509_SIGNATURE_UNSUPPORTED` as a missing capability. Both leave
the signature check incomplete.
