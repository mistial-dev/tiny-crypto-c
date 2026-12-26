<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Verify a certificate with its issuer key

The program tries the same issuer key twice. It changes the last signature byte on the second
attempt. A parser can still read the modified certificate, but the signature check must reject
it.

The issuer signs the encoded TBSCertificate. Keep both DER files alive
and unchanged while their certificate views are in use. This test uses the
synthetic RSA pair in `tests/vectors/twic/synthetic/nexgen`. The issuer
file supplies a public key for this check. A trust decision also requires
a [valid path](/c/x509-path/), acceptable usage and revocation evidence.

## Prepare the provider and test the result

Save as `verify.c`. The 16 frames bound nesting depth and the 32 OID
slots bound extension count. The RSA workspace accommodates keys up to
3072 bits. An EC issuer needs an EC workspace too. Serialize access to
shared scratch or allocate separate scratch for concurrent calls.

```c
#include <tiny_crypto/x509_crypto.h>
#include <stdio.h>



static size_t load(const char* path, uint8_t data[4096])
{
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    const size_t n = fread(data, 1, 4096, f);
    const int complete = fgetc(f) == EOF && !ferror(f);
    fclose(f);
    return complete ? n : 0;
}

int main(void)
{
    uint8_t root[4096], leaf[4096];
    const size_t r = load("issuer.der", root);
    const size_t n = load("card.der", leaf);
    if (!r || !n) return 1;
    const TC_TLV_limits bounds = {4096,4096,1024,16};
    TC_TLV_frame frames[16];
    TC_bytes oids[32];
    TC_X509_workspace parser = {{frames,16}, oids,32};
    TC_X509_certificate issuer, card;
    TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(3072)];
    TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
    const TC_X509_native_workspace scratch = {
        .rsa = &rsa,
        .signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
    const TC_X509_signature_provider provider = TC_X509_native_provider(&scratch);
    if (TC_X509_read((TC_bytes){root,r}, &bounds, &parser, &issuer) != TC_OK) return 2;
    for (int changed = 0; changed <= 1; ++changed) {
        if (changed) leaf[n - 1] ^= 1;
        if (TC_X509_read((TC_bytes){leaf,n}, &bounds, &parser, &card) != TC_OK) return 3;
        size_t work = 2000000;
        const TC_X509_signature_result status = TC_X509_signature_verify(
            &card, &issuer.public_key, &provider, &work);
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
cc -std=c99 -Ibuild-cert/install/include verify.c build-cert/install/lib/libtiny-crypto-c.a -o build-cert/verify
(cd tests/vectors/twic/synthetic/nexgen && ../../../../../build-cert/verify)
```

Zero means the unmodified signature verified and the modified one parsed
but failed verification. Treat `TC_X509_SIGNATURE_LIMIT` as an exhausted
budget and `TC_X509_SIGNATURE_UNSUPPORTED` as a missing capability. Neither
result establishes whether the key signed the certificate.
