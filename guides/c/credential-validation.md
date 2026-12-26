<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Match a TWIC certificate to a card identifier in C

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

Use the [full native build](/c/examples/). Save the program as
`check.c` in the repository root. Set `prefix` to the absolute install
directory and run it from the directory containing the six test files.

```sh
cc -std=c99 -I"$prefix/include" check.c "$prefix/lib/libtiny-crypto-c.a" -o check
program="$PWD/check"
(cd tests/vectors/twic/synthetic/nexgen && "$program")
```

```c
#include <tiny_crypto/piv_card_check.h>
#include <tiny_crypto/piv_key_proof.h>
#include <tiny_crypto/twic_uuid.h>
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_store.h>
#include <stdio.h>
#include <stdlib.h>

enum { capacity = 4096 };

static int load(const char *name, uint8_t data[capacity], TC_bytes *out)
{
    FILE *file = fopen(name, "rb");
    if (!file) return 0;
    size_t n = fread(data, 1, capacity, file);
    int complete = n && fgetc(file) == EOF && !ferror(file);
    if (fclose(file) || !complete) return 0;
    *out = (TC_bytes){data, n};
    return 1;
}

static int check(const TC_validation_capacity *sizes, TC_buffer arena)
{
    TC_validation_workspace workspace;
    if (TC_validation_workspace_init(sizes, arena, &workspace) != TC_RESULT_OK)
        return 0;

    uint8_t files[6][capacity];
    TC_bytes root, issuer, card, lists[2], object;
    if (!load("root.der", files[0], &root) ||
        !load("issuer.der", files[1], &issuer) ||
        !load("card.der", files[2], &card) ||
        !load("root-crl.der", files[3], &lists[0]) ||
        !load("issuer-crl.der", files[4], &lists[1]) ||
        !load("signed-chuid.bin", files[5], &object))
        return 0;

    TC_TLV_frame frames[32];
    TC_bytes oids[128];
    const TC_X509_workspace parser = {{frames, 32}, oids, 128};
    const TC_TLV_limits limits = {capacity, capacity, 2048, 32};
    TC_X509_certificate certificate;
    TC_X509_store_anchor anchor;
    if (TC_X509_read(root, &limits, &parser, &certificate) != TC_RESULT_OK ||
        TC_X509_store_anchor_from_certificate(&certificate, &limits, &parser,
                                               &anchor) != TC_RESULT_OK)
        return 0;

    const TC_bytes candidates[] = {issuer, root};
    const TC_X509_store_array store = {candidates, 2, &anchor, 1};
    TC_X509_store_source source;
    TC_X509_crl_record records[2];
    TC_X509_crl_index index;
    size_t work = 100000000;
    if (TC_X509_store_array_source(&store, &source) != TC_RESULT_OK ||
        TC_X509_crl_index_init(lists, 2, &limits, &parser, &work, records, 2,
                               &index) != TC_RESULT_OK)
        return 0;

    TC_ECDSA_workspace ec;
    TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
    TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
    const TC_X509_native_workspace scratch = {
        .ec = &ec,
        .rsa = &rsa,
        .signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
    TC_validation_options options = {0};
    options.signatures = TC_X509_native_provider(&scratch);
    options.at = (TC_X509_time){2026, 1, 1, 0, 0, 0};
    options.parsing = limits;
    options.max_input = capacity;
    options.max_certificates = sizes->path;
    options.max_candidates = 2;
    options.max_candidate_bytes = 2 * capacity;
    options.revocation = TC_VALIDATION_REVOCATION_REQUIRED;

    TC_validation_context context;
    const TC_validation_trust trust = {&source, &index};
    if (TC_validation_context_init(&trust, &options, &workspace.credential,
                                   &context) != TC_RESULT_OK)
        return 0;

    const TC_PIV_card_certificate_request request = {
        card, TC_TWIC_NEXGEN_CARD, TC_PIV_KEY_CARD_AUTHENTICATION, 0, {NULL, 0}
    };
    TC_PIV_card_certificate_report report;
    if (TC_PIV_card_certificate_validate(&request, &context, &work, &report)
            != TC_CREDENTIAL_VALID || !report.certificate.revocation_checked)
        return 0;

    TC_PIV_CHUID chuid;
    TC_FASCN fields;
    int matched = 0;
    const TC_bytes id = report.identifiers.fascn;
    return TC_PIV_CHUID_read(object, TC_PIV_CHUID_CONTAINER,
                             TC_CHUID_PROFILE_TWIC_SIGNED, &chuid) == TC_RESULT_OK &&
           TC_FASCN_read(id, &fields) == TC_RESULT_OK &&
           TC_ct_equal(id, chuid.fascn) == TC_OK &&
           TC_TWIC_uuid_match(chuid.card_uuid, &fields, &matched) == TC_RESULT_OK &&
           matched;
}

int main(void)
{
    TC_validation_capacity sizes;
    size_t n;
    if (TC_validation_capacity_init(TC_VALIDATION_DESKTOP, &sizes) != TC_RESULT_OK ||
        TC_validation_workspace_size(&sizes, &n) != TC_RESULT_OK)
        return 1;
    uint8_t *storage = malloc(n);
    if (!storage) return 1;
    int ok = check(&sizes, (TC_buffer){storage, n});
    free(storage);
    if (!ok) return 1;
    puts("Certificate and CHUID identifiers agree");
    return 0;
}
```

## Read the result

Success prints `Certificate and CHUID identifiers agree`. A missing file,
an input over 4096 bytes, an exhausted work budget, a validation failure
or an identifier mismatch stops the program with exit status 1.
`TC_TWIC_uuid_match` reports two things. Its return status tells you whether
the comparison ran. The value of `matched` tells you whether it succeeded.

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
signature](/c/validation/) and require the live card to prove possession
of the private key before accepting the credential.
