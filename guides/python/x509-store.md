<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Replace trusted certificates while a Python reader is running

A certificate check starts with one trusted root. Before it finishes, an
administrator removes that root. A reader that already acquired the old
revision can finish with the same issuers and revocation lists it started
with. The next reader must see that trust has been removed.

This example uses NIST PKITS path test 1. It publishes the test root at
revision 1, holds a reader open, then publishes an empty revision 2.
Only the first reader can validate the test certificate.

## Publish, read and remove trust

Use the [full Python build](/python/api/). Save the script as
`x509-store.py` in the repository root and run `python x509-store.py "$LIB"`.

```python
import sys
from datetime import datetime, timezone
from pathlib import Path
from tiny_crypto import Crypto, StaleRevisionError, Trust, TrustRecords

crypto = Crypto(sys.argv[1])
base = Path("tests/vectors/x509/nist/pkits")


def cert(name):
    return (base / "certs" / (name + ".crt")).read_bytes()


root = cert("TrustAnchorRootCertificate")
issuer = cert("GoodCACert")
leaf = cert("ValidCertificatePathTest1EE")
crls = tuple((base / "crls" / (name + ".crl")).read_bytes()
             for name in ("TrustAnchorRootCRL", "GoodCACRL"))
records = Trust((root,), (issuer, root), crls)
at = datetime(2026, 9, 29, 18, tzinfo=timezone.utc)
capacity = sum(map(len, (*records.anchors, *records.candidates, *records.crls)))
store = crypto.x509_store(slots=2, bytes_per_slot=capacity)

with store.prepare(records) as update:
    update.publish(expected_revision=0)

with store.acquire() as first:
    if first is None or first.revision != 1:
        raise RuntimeError("Missing first publication")
    with store.prepare(None) as removal:
        removal.publish(expected_revision=first.revision)

    with store.acquire() as current:
        if current is None or current.revision != 2 or current.trust is not None:
            raise RuntimeError("Expected an empty second revision")
        print("Revision 2 has no trusted roots")

    trust = first.trust
    if trust is None:
        raise RuntimeError("Missing original records")
    report = crypto.validate_certificate(leaf, trust, at)
    if report.anchor_index != 0 or not report.revocation_checked:
        raise RuntimeError("Unexpected certificate path")
    print("Revision 1 verified the path and checked revocation")

try:
    with store.prepare(records) as outdated:
        outdated.publish(expected_revision=1)
except StaleRevisionError:
    print("Discarded an update based on revision 1")
else:
    raise RuntimeError("Stale update restored trust")

# Retain the issuer and CRLs for inspection while the root is withdrawn.
pending = TrustRecords(candidates=(issuer,), crls=crls)
with store.prepare(pending) as update:
    update.publish(expected_revision=2)
with store.acquire() as reader:
    if reader is None or reader.trust is not None or reader.records != pending:
        raise RuntimeError("Unexpected trust or missing records")
    saved = reader.records
    revision = reader.revision

# Reuse the owned copy after releasing the reader.
with store.prepare(saved) as update:
    update.publish(expected_revision=revision)
with store.acquire() as reader:
    if reader is None or reader.records != saved or reader.trust is not None:
        raise RuntimeError("Re-publishing changed the records")
    print("The issuer and both CRLs remain available without a trusted root")
```

## Read the current revision safely

Before the first publication, `acquire()` yields `None`. After an explicit
removal, it yields a reader with a revision number and `reader.trust` set
to `None`. Deny validation in either case. Falling back to cached roots
would undo the removal.

Use `reader.records` to inspect all three lists, including issuers and
certificate revocation lists (CRLs) retained without a trusted root.
`TrustRecords` accepts each list independently. Validation requires a
`Trust` object with at least one anchor. Pass `reader.trust` to the
validator only after checking that it contains a value.

Read these properties inside the block. The first access to either
property copies the DER bytes. Both properties share that copy. Reading
only `reader.revision` avoids copying the records. The saved copy remains
usable after the reader exits, so acquire a fresh reader for each new
decision. If your policy requires immediate removal,
use the same application lock for publication and the final decision.
Under that lock, check that the revision is still current before acting
on the result.

## Budget space and handle conflicting updates

Each slot holds one set of records. The root appears twice in this example
because it serves both as a trust anchor and as a candidate CRL signer.
Count both copies. Use `crypto.x509_store_size(slots, bytes_per_slot)` to
include native metadata in your memory estimate.

Two slots fit the active revision and its replacement. After removal, the
open reader keeps the first slot busy. The next update can reuse that
slot once the reader exits. A full store or an oversized set of records
raises `OverflowError`.

Preparation copies the records. Your application must check the proposed
certificates and authorize the change before publication. If another
writer published first, `StaleRevisionError` lets you exit the block,
discard the outdated records and review the change against the current
revision. Keep approved records in persistent storage if they must
survive a restart.

The fixed time belongs to the test data. See [certificate path
validation](/python/x509-path/) for evaluation time and usage policy.
