<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace trusted certificates while a C++ reader is running

A certificate check starts with one trusted root. An administrator removes
the root before the check finishes. A `StoreReader` keeps the original
certificate source available to that check. The next reader sees the removal.

## Publish a root and then remove it

This C++11 program uses NIST PKITS path test 1. It publishes the root at
revision 1, acquires a reader and publishes an empty revision 2. It then
validates the test certificate through the first reader and rejects an
update that would have restored the root.

Use the [full native build](/cpp/examples/). Save the program as `store.cpp`
in the source checkout and set `prefix` to the absolute installation path.
Run it from the same directory as the other native examples. The relative
paths below lead from there to the PKITS files.

```sh
c++ -std=c++11 -I"$prefix/include" store.cpp "$prefix/lib/libtiny-crypto-c.a" -o store
program="$PWD/store"
(cd tests/vectors/twic/synthetic/nexgen && "$program")
```

```cpp
#include <tiny_crypto/cms.hpp>
#include <tiny_crypto/x509_crl.hpp>
#include <tiny_crypto/x509_validation.hpp>
#include <fstream>
#include <iostream>
#include <vector>

namespace tc = tiny_crypto;
constexpr size_t capacity = 4096;

struct File {
    uint8_t data[capacity + 1];
    tc::bytes view;

    bool load(const char *name) {
        std::ifstream file(name, std::ios::binary);
        file.read(reinterpret_cast<char *>(data), sizeof data);
        auto n = file.gcount();
        if (n <= 0 || !file.eof() || file.bad()) return false;
        view = {data, static_cast<size_t>(n)};
        return true;
    }
};

bool validate(const tc::x509::StoreReader& reader, tc::bytes leaf,
              const tc::x509::crl_index& index, const TC_TLV_limits& limits, size_t& work)
{
    TC_validation_capacity sizes;
    size_t n;
    if (tc::validation::init_capacity(TC_VALIDATION_DESKTOP, sizes) != TC_RESULT_OK ||
        tc::validation::workspace_size(sizes, n) != TC_RESULT_OK)
        return false;
    using Unit = TC_validation_storage;
    std::vector<Unit> arena(n / sizeof(Unit) + (n % sizeof(Unit) != 0));
    tc::validation::Workspace workspace;
    if (workspace.init(sizes, {reinterpret_cast<uint8_t *>(arena.data()), n}) != TC_RESULT_OK)
        return false;

    TC_ECDSA_workspace ec;
    TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
    TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
    tc::x509::native_workspace scratch{};
    scratch.ec = &ec;
    scratch.rsa = &rsa;
    scratch.signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK;
    TC_validation_options options{};
    options.signatures = tc::x509::native_provider(scratch);
    options.at = {2026, 9, 29, 18, 0, 0};
    options.parsing = limits;
    options.max_input = capacity;
    options.max_certificates = sizes.path;
    options.max_candidates = 2;
    options.max_candidate_bytes = 2 * capacity;
    options.revocation = TC_VALIDATION_REVOCATION_REQUIRED;

    TC_validation_context context;
    const TC_validation_trust trust = {reader.source(), &index};
    if (tc::validation::init_context(trust, options, workspace.credential(),
                                     context) != TC_RESULT_OK)
        return false;

    TC_X509_validation_report report;
    return tc::validation::validate_certificate(leaf, context, work, report) == TC_CREDENTIAL_VALID &&
           report.anchor_index == 0 && report.revocation_checked;
}

int main()
{
    File root, issuer, leaf, rootList, issuerList;
    if (!root.load("../../../x509/nist/pkits/certs/TrustAnchorRootCertificate.crt") ||
        !issuer.load("../../../x509/nist/pkits/certs/GoodCACert.crt") ||
        !leaf.load("../../../x509/nist/pkits/certs/ValidCertificatePathTest1EE.crt") ||
        !rootList.load("../../../x509/nist/pkits/crls/TrustAnchorRootCRL.crl") ||
        !issuerList.load("../../../x509/nist/pkits/crls/GoodCACRL.crl"))
        return 1;

    TC_TLV_frame frames[32];
    tc::bytes oids[128];
    const tc::x509::workspace parser = {{frames, 32}, oids, 128};
    const TC_TLV_limits limits = {capacity, capacity, 2048, 32};
    tc::x509::certificate certificate;
    tc::x509::store_anchor anchor;
    if (tc::x509::read_certificate(root.view, limits, parser, certificate) != TC_RESULT_OK ||
        tc::x509::anchor_from_certificate(certificate, limits, parser, anchor) != TC_RESULT_OK)
        return 1;

    const tc::bytes candidates[] = {issuer.view, root.view};
    const tc::x509::store_array array = {candidates, 2, &anchor, 1};
    tc::x509::store_source source;
    const tc::bytes lists[] = {rootList.view, issuerList.view};
    tc::x509::crl_record records[2];
    tc::x509::crl_index index;
    size_t work = 100000000;
    if (tc::x509::array_source(array, source) != TC_RESULT_OK ||
        tc::x509::index_crls(lists, limits, parser, work, records, index) != TC_RESULT_OK)
        return 1;

    tc::x509::StoreSlot original, removal;
    tc::x509::Store store;
    tc::x509::StoreReader initial;
    if (store.acquire(initial) != TC_RESULT_END || original.prepare(source) != TC_RESULT_OK ||
        store.publish(0, original) != TC_RESULT_OK || store.revision() != 1)
        return 1;

    const size_t revision = store.revision();
    {
        tc::x509::StoreReader first, current;
        const tc::x509::store_source empty{};
        if (store.acquire(first) != TC_RESULT_OK ||
            removal.prepare(empty) != TC_RESULT_OK ||
            store.publish(revision, removal) != TC_RESULT_OK ||
            store.revision() != 2 || store.acquire(current) != TC_RESULT_OK ||
            current.source()->anchor_count != 0 || current.source()->candidate_count != 0)
            return 1;
        std::cout << "Revision 2 has no trusted roots\n";

        if (original.state() != TC_SNAPSHOT_RETIRED ||
            !validate(first, leaf.view, index, limits, work))
            return 1;
        std::cout << "Revision 1 verified the path and checked revocation\n";
    }

    if (original.state() != TC_SNAPSHOT_FREE || original.prepare(source) != TC_RESULT_OK ||
        store.publish(revision, original) != TC_RESULT_INVALID ||
        original.discard() != TC_RESULT_OK || store.revision() != 2)
        return 1;
    std::cout << "Discarded an update based on revision 1\n";
}
```

## Tell an empty store from a removal

Before the first publication, `acquire` returns `TC_RESULT_END`. After the
removal, it succeeds and the reader sees zero anchors. Stop validation
in both cases. Reusing a cached root would undo the removal.

## Keep the records alive

The root has two roles. The anchor grants trust. The candidate list
includes the same root so the validator can find the signer of the
root’s certificate revocation list (CRL). The intermediate certificate
is a candidate too. The validator checks both CRLs at the fixed test
time. Use a trusted evaluation time for real requests.

`StoreSlot::prepare` copies a source descriptor. It borrows the `store_array`, its arrays
and certificate bytes. Keep them at stable addresses, unchanged, until
the slot becomes free. The CRL index is separate. Keep the matching index,
records and CRL bytes alive for each validation that uses them.

The inner scope keeps both readers alive until the check finishes.
Their destructors release the slots. Once the last reader of revision 1
exits, the original slot becomes free and can hold another update.
Calling `release()` lets you end a borrow earlier. All views from
`source()` expire with that borrow.

## Handle competing writers

Authorize and persist each change before publication. A stale revision
returns `TC_RESULT_INVALID` and leaves the proposed update prepared.
Discard it and review the latest revision before proposing another change.

The example runs on one thread. In a shared store, hold the same lock
for every store operation, including reader destruction. Acquire the
reader and record its revision together under that lock. If removal must
take effect immediately, check the revision again under the lock before
acting on a result from the earlier reader.
