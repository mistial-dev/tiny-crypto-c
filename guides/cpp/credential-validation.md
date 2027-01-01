<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Match a TWIC certificate to a card identifier in C++

A reader has two records from a synthetic NEXGEN card. Slot 9E holds the
card authentication certificate. The Cardholder Unique Identifier (CHUID)
contains a 25-byte Federal Agency Smart Credential Number (FASC-N) and a
card UUID. How can the reader tell whether the records agree?

First validate the certificate for card authentication. Then compare all
25 bytes of its FASC-N with the CHUID. The UUID encodes only three fields
of that number, so check it separately against the agency, system and
credential numbers decoded from the certificate.

## Set up the certificate check

Only `root.der` serves as a trust anchor. Both the root and the issuer are
available to build the certificate chain. The two certificate revocation
lists (CRLs) cover the issuer and the card certificate. Indexing the lists
makes them searchable. The validation step checks the evidence and requires
coverage for the entire path.

Use the [full native build](/cpp/examples/). Save the program as
`check.cpp` in the repository root. Set `prefix` to the absolute install
directory and run it from the directory containing the six test files.

```sh
c++ -std=c++11 -I"$prefix/include" check.cpp "$prefix/lib/libtiny-crypto-c.a" -o check
program="$PWD/check"
(cd tests/vectors/twic/synthetic/nexgen && "$program")
```

```cpp
#include <tiny_crypto/cms.hpp>
#include <tiny_crypto/fascn.hpp>
#include <tiny_crypto/piv_card_check.hpp>
#include <tiny_crypto/piv_key_proof.h>
#include <tiny_crypto/piv_objects.hpp>
#include <tiny_crypto/twic.hpp>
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

int main()
{
    TC_validation_capacity sizes;
    size_t n;
    if (tc::validation::init_capacity(TC_VALIDATION_DESKTOP, sizes) != TC_RESULT_OK ||
        tc::validation::workspace_size(sizes, n) != TC_RESULT_OK)
        return 1;
    using Unit = TC_validation_storage;
    std::vector<Unit> arena(n / sizeof(Unit) + (n % sizeof(Unit) != 0));
    tc::validation::Workspace workspace;
    if (workspace.init(sizes, {reinterpret_cast<uint8_t *>(arena.data()), n}) != TC_RESULT_OK)
        return 1;

    File root, issuer, card, rootList, issuerList, object;
    if (!root.load("root.der") || !issuer.load("issuer.der") ||
        !card.load("card.der") || !rootList.load("root-crl.der") ||
        !issuerList.load("issuer-crl.der") || !object.load("signed-chuid.bin"))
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
    const tc::x509::store_array store = {candidates, 2, &anchor, 1};
    tc::x509::store_source source;
    const tc::bytes lists[] = {rootList.view, issuerList.view};
    tc::x509::crl_record records[2];
    tc::x509::crl_index index;
    size_t work = 100000000;
    if (tc::x509::array_source(store, source) != TC_RESULT_OK ||
        tc::x509::index_crls(lists, limits, parser, work, records, index) != TC_RESULT_OK)
        return 1;

    TC_ECDSA_workspace ec;
    TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
    TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
    tc::x509::native_workspace scratch{};
    scratch.ec = &ec;
    scratch.rsa = &rsa;
    scratch.signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK;
    TC_validation_options options{};
    options.signatures = tc::x509::native_provider(scratch);
    options.at = {2026, 1, 1, 0, 0, 0};
    options.parsing = limits;
    options.max_input = capacity;
    options.max_certificates = sizes.path;
    options.max_candidates = 2;
    options.max_candidate_bytes = 2 * capacity;
    options.revocation = TC_VALIDATION_REVOCATION_REQUIRED;

    TC_validation_context context;
    const TC_validation_trust trust = {&source, &index};
    if (tc::validation::init_context(trust, options, workspace.credential(),
                                     context) != TC_RESULT_OK)
        return 1;

    const tc::piv_card_certificate_request request = {
        card.view, TC_TWIC_NEXGEN_CARD, TC_PIV_KEY_CARD_AUTHENTICATION, 0, {}
    };
    tc::piv_card_certificate_result report;
    if (tc::piv_card_certificate_validate(request, context, work, report)
            != TC_CREDENTIAL_VALID || !report.certificate.revocation_checked)
        return 1;

    TC_PIV_CHUID chuid;
    tc::fascn::fields fields;
    int matched = 0;
    const auto id = report.identifiers.fascn;
    if (tc::piv::read_chuid(object.view, TC_PIV_CHUID_CONTAINER,
                            TC_CHUID_PROFILE_TWIC_SIGNED, chuid) != TC_RESULT_OK ||
        tc::fascn::read(id, fields) != TC_RESULT_OK ||
        tc::ct_equal(id, chuid.fascn) != TC_OK ||
        tc::twic::uuid_match(chuid.card_uuid, fields, matched) != TC_RESULT_OK ||
        !matched)
        return 1;
    std::cout << "Certificate and CHUID identifiers agree\n";
}
```

## Read the result

Success prints `Certificate and CHUID identifiers agree`. A missing file,
an input over 4096 bytes, an exhausted work budget, a validation failure
or an identifier mismatch stops the program with exit status 1.
`uuid_match` reports two things. Its return status tells you whether
the comparison ran. The value of `matched`, 1 or 0, tells you whether it succeeded.

Keep the six input buffers in place while using the report and CHUID.
Their fields point into the original data. The validation context also
borrows the trust sources, options and workspace. Use a separate workspace
for each concurrent check.

## Decide what the reader can trust

The test uses January 1, 2026 UTC and a local test root. A deployed reader
needs a trusted clock, independently provisioned anchors and current
revocation evidence.

The signed CHUID profile checks the layout of the object. Someone could
copy matching identifiers into a different object. [Verify the CHUID
signature](/cpp/validation/) and require the live card to prove possession
of the private key before accepting the credential.
