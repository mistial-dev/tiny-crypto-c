<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Set a work limit for PBKDF2

A file header tells you how to derive a key from a password. It includes a
salt, an iteration count and a key length. Before you spend time deriving
the key, check how much work the file asks for.

PBKDF2 with HMAC-SHA-256 produces 32 bytes per block. A request for **33
bytes** needs a second block for the last byte. At 10 iterations per block,
that costs 20 HMAC calls. Try a budget of 19 first, then 20 with the same
inputs. The second call should produce the following 33 bytes.

```text
23ce86ad987b9b90be014d07a1a1f076af0ca77a7028a175a8b03d23cd40bf124f
```

## Check both sides of the limit

These public test inputs use a small iteration count so you can check
the arithmetic. The password is the seven ASCII bytes of `example`.
The salt is 16 copies of the byte `0x51`.

Save this as `derive.py` and run `python derive.py "$LIB"` with the
[full Python build](/python/api/). `pbkdf2_size` gives the digest width.
Check the result against Python's `hashlib`.

```python
import hashlib
import hmac
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
algorithm = Digest.SHA256
password, salt = b"example", b"Q" * 16
iterations = 10
result = bytearray(33)
width = crypto.pbkdf2_size(algorithm)
if not width:
    raise NotImplementedError("PBKDF2-SHA256 unavailable")
blocks = (len(result) + width - 1) // width
try:
    try:
        crypto.pbkdf2_into(algorithm, password, salt, iterations, 19, result)
    except OverflowError:
        pass
    else:
        raise RuntimeError("Expected the work limit")
    assert iterations * blocks == 20
    crypto.pbkdf2_into(algorithm, password, salt, iterations, 20, result)
    print(result.hex())
    reference = hashlib.pbkdf2_hmac("sha256", password, salt, iterations, len(result))
    if not hmac.compare_digest(result, reference):
        raise RuntimeError("PBKDF2 mismatch")
finally:
    result[:] = bytes(len(result))
```

## Compare the cost of a 33-byte key

The file format tells you which hash to use. Changing it changes the key,
even if you keep the password, salt and iteration count the same.
For this exercise, hold those three inputs fixed and try each supported
hash in a separate run of PBKDF2.

| HMAC hash | Bytes per block | Blocks for 33 bytes | Calls at 10 iterations |
| --- | ---: | ---: | ---: |
| SHA-1 | 20 | 2 | 20 |
| SHA-224 | 28 | 2 | 20 |
| SHA-256 | 32 | 2 | 20 |
| SHA-384 | 48 | 1 | 10 |
| SHA-512 | 64 | 1 | 10 |

Use the [full build](/python/examples/) for this second program. The
SHA-256 line should match the first example. For SHA-384 and SHA-512,
one block already contains all 33 bytes, so a budget of 10 works.

```python
import sys
from tiny_crypto import Crypto, Digest

crypto = Crypto(sys.argv[1])
salt = bytes([0x51]) * 16
key = bytearray(33)
for digest in (Digest.SHA1, Digest.SHA224, Digest.SHA256, Digest.SHA384, Digest.SHA512):
    width = crypto.pbkdf2_size(digest)
    if not width:
        raise NotImplementedError(digest.name)
    budget = 20 if width < len(key) else 10
    try:
        crypto.pbkdf2_into(digest, b"example", salt, 10, budget, key)
        print(digest.name.lower(), key.hex())
    finally:
        key[:] = bytes(len(key))
```

## Read a file safely

Set a maximum HMAC budget in your application. Computing the budget from
the file's iteration count would let the file choose the limit. Check the
salt, password and requested key lengths before allocating memory. Also
enforce your minimum iteration policy when creating new records.

Only print derived bytes for public test inputs. A successful derivation
gives you key bytes even for a wrong password. Use the file format's
[authentication check](/python/aead/) before using the decrypted content.
If the input is already a shared secret, check whether the format calls for
[HKDF](/python/hkdf/) instead.
