<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace trusted certificates while a C reader is running

A certificate check starts with one trusted root. Before the check
finishes, an administrator removes that root. The reader already
running can finish with the original certificate chain. A reader
starting after the change sees an empty set of trust anchors.

## Publish a root and then remove it

This C99 program uses NIST PKITS path test 1. It publishes a certificate
source at revision 1 and acquires a reference to it. After publishing
an empty source at revision 2, it uses the original reference to
[validate the path](/c/x509-path/) and check revocation. Finally, a
writer tries to restore the old root using an outdated revision number.

Use the [full native build](/c/examples/). Save the program as `store.c`
in the repository root and set `prefix` to the absolute installation
path. The native examples share a working directory. The `PKITS` path
leads from there to the certificate files.

```sh
cc -std=c99 -I"$prefix/include" store.c "$prefix/lib/libtiny-crypto-c.a" -o store
program="$PWD/store"
(cd tests/vectors/twic/synthetic/nexgen && "$program")
```

```c
#include <tiny_crypto/validation.h>
#include <tiny_crypto/x509_crypto.h>
#include <tiny_crypto/x509_store.h>
#include <stdio.h>
#include <stdlib.h>

#define PKITS "../../../x509/nist/pkits/"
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

static int verify(const TC_X509_store_snapshot *reader, const TC_X509_crl_index *index,
                  TC_bytes leaf, TC_TLV_limits limits, size_t *work)
{
    TC_validation_capacity sizes;
    TC_validation_workspace workspace;
    size_t n;
    if (TC_validation_capacity_init(TC_VALIDATION_DESKTOP, &sizes) != TC_RESULT_OK ||
        TC_validation_workspace_size(&sizes, &n) != TC_RESULT_OK)
        return 0;
    uint8_t *arena = malloc(n);
    if (!arena) return 0;

    TC_ECDSA_workspace ec;
    TC_RSA_word words[TC_RSA_VERIFY_WORKSPACE_WORDS(TC_RSA_MAX_MODULUS_BITS)];
    TC_RSA_workspace rsa = {words, sizeof words / sizeof *words};
    const TC_X509_native_workspace scratch = {
        .ec = &ec,
        .rsa = &rsa,
        .signature_work = TC_X509_NATIVE_DEFAULT_SIGNATURE_WORK};
    TC_validation_options options = {0};
    options.signatures = TC_X509_native_provider(&scratch);
    options.at = (TC_X509_time){2026, 9, 29, 18, 0, 0};
    options.parsing = limits;
    options.max_input = capacity;
    options.max_certificates = sizes.path;
    options.max_candidates = 2;
    options.max_candidate_bytes = 2 * capacity;
    options.revocation = TC_VALIDATION_REVOCATION_REQUIRED;

    const TC_validation_trust trust = {&reader->source, index};
    TC_validation_context context;
    TC_X509_validation_report report;
    int ok = TC_validation_workspace_init(&sizes, (TC_buffer){arena, n},
                                           &workspace) == TC_RESULT_OK &&
             TC_validation_context_init(&trust, &options, &workspace.credential,
                                        &context) == TC_RESULT_OK &&
             TC_X509_validate(leaf, &context, work, &report) == TC_CREDENTIAL_VALID &&
             report.anchor_index == 0 && report.revocation_checked;
    free(arena);
    return ok;
}

static TC_TLV_result publish(TC_X509_store *store, TC_X509_store_snapshot *slot,
                             const TC_X509_store_source *source, size_t expected)
{
    TC_TLV_result result = TC_X509_store_prepare(slot, source);
    if (result != TC_TLV_OK) return result;
    result = TC_X509_store_publish(store, expected, slot);
    if (result != TC_TLV_OK && TC_X509_store_discard(slot) != TC_TLV_OK)
        return TC_TLV_ARGUMENT;
    return result;
}

static int remove_trust(TC_X509_store *store, TC_X509_store_snapshot *slot)
{
    const TC_X509_store_source empty = {0};
    TC_X509_store_snapshot *current;
    if (publish(store, slot, &empty, 1) != TC_TLV_OK ||
        TC_X509_store_acquire(store, &current) != TC_TLV_OK)
        return 0;
    int removed = store->revision == 2 && current->source.anchor_count == 0;
    if (TC_X509_store_release(current) != TC_TLV_OK || !removed)
        return 0;
    puts("Revision 2 has no trusted roots");
    return 1;
}

int main(void)
{
    uint8_t files[5][capacity];
    TC_bytes root, issuer, leaf, lists[2];
    if (!load(PKITS "certs/TrustAnchorRootCertificate.crt", files[0], &root) ||
        !load(PKITS "certs/GoodCACert.crt", files[1], &issuer) ||
        !load(PKITS "certs/ValidCertificatePathTest1EE.crt", files[2], &leaf) ||
        !load(PKITS "crls/TrustAnchorRootCRL.crl", files[3], &lists[0]) ||
        !load(PKITS "crls/GoodCACRL.crl", files[4], &lists[1]))
        return 1;

    TC_TLV_frame frames[32];
    TC_bytes oids[128];
    const TC_X509_workspace parser = {{frames, 32}, oids, 128};
    const TC_TLV_limits limits = {capacity, capacity, 2048, 32};
    TC_X509_certificate certificate;
    TC_X509_store_anchor anchor;
    if (TC_X509_read(root, &limits, &parser, &certificate) != TC_RESULT_OK ||
        TC_X509_store_anchor_from_certificate(&certificate, &limits, &parser,
                                               &anchor) != TC_RESULT_OK)
        return 1;

    const TC_bytes candidates[] = {issuer, root};
    const TC_X509_store_array records = {candidates, 2, &anchor, 1};
    TC_X509_store_source source;
    TC_X509_crl_record crls[2];
    TC_X509_crl_index index;
    size_t work = 100000000;
    if (TC_X509_store_array_source(&records, &source) != TC_TLV_OK ||
        TC_X509_crl_index_init(lists, 2, &limits, &parser, &work, crls, 2,
                               &index) != TC_TLV_OK)
        return 1;

    TC_X509_store store = {0};
    TC_X509_store_snapshot first = {0}, second = {0};
    TC_X509_store_snapshot *old;
    if (publish(&store, &first, &source, 0) != TC_TLV_OK ||
        TC_X509_store_acquire(&store, &old) != TC_TLV_OK)
        return 1;

    int ok = remove_trust(&store, &second) && verify(old, &index, leaf, limits, &work);
    if (TC_X509_store_release(old) != TC_TLV_OK || !ok)
        return 1;
    puts("Revision 1 verified the path and checked revocation");

    /* The last release freed the first slot. Try an outdated update. */
    if (publish(&store, &first, &source, 1) != TC_TLV_INVALID || store.revision != 2)
        return 1;
    puts("Discarded an update based on revision 1");
    return 0;
}
```

A successful run prints three lines.

```text
Revision 2 has no trusted roots
Revision 1 verified the path and checked revocation
Discarded an update based on revision 1
```

## Keep the records alive

The trust anchor identifies the root the application accepts. The
candidate list contains both the intermediate issuer and the root. This
lets the validator find the signers of both certificate revocation
lists (CRLs). The CRL index belongs to the application. Keep the index,
its records and the original CRL bytes together for the entire check.
The fixed evaluation time belongs to the test. Use a trusted clock for
live decisions.

`TC_X509_store_prepare` copies the source descriptor. Its callbacks
still refer to the original array, anchor and certificate bytes.
Keep those objects and the slot at stable addresses until the slot
is free. Pair each successful acquire with one release, even if the
check fails. The final release of revision 1 frees the first slot
for reuse.

## Handle competing updates

Before the first publication, `TC_X509_store_acquire` returns
`TC_TLV_END`. After the removal, acquisition succeeds but the source
contains zero anchors. Deny new validation requests in both cases.

Authorize and persist a proposed change before publishing it. A stale
revision returns `TC_TLV_INVALID` and leaves the update prepared.
The helper discards that update so the application can review the
current revision before trying again.

The example runs on one thread. In a shared application, use the same
lock for all store calls. Acquire the snapshot and read `store.revision`
under that lock. If removal must take effect immediately, check the
revision under the same lock when acting on the validation result.
