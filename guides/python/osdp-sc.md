<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Exchange an OSDP Secure Channel frame in Python

This loopback example creates a controller and peripheral with a provisioned
test key. The fixed random values reproduce a test exchange. Use fresh random
values and a protected device key for each real handshake.

Use the [full Python build](/python/api/). From the repository root, run
`python osdp-sc.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto_osdp import KeySource, Osdp

osdp = Osdp(sys.argv[1])
source = KeySource.PROVISIONED
key = bytes(range(16, 32))
controller = bytes.fromhex("b0b1b2b3b4b5b6b7")
peripheral = bytes.fromhex("a0a1a2a3a4a5a6a7")
payload = b"\x10"
if osdp.ciphertext_size(len(payload)) != 16:
    raise ValueError("Unexpected frame size")

with osdp.start_controller(source, key, controller) as acu, \
        osdp.start_peripheral(source, key, controller, peripheral) as pd:
    proof = acu.verify_peripheral(peripheral, pd.proof)
    acu.complete(pd.complete(proof))
    prefix = bytes.fromhex("53001e000d021780")
    encrypted, tag = acu.seal(prefix, payload)
    if pd.open(prefix, encrypted, tag) != payload:
        raise RuntimeError("OSDP payload mismatch")
print("Protected frame verified")
```

## Build the prefix before sealing

Both sides use the same prefix to authenticate the frame. It includes
the frame length, control byte, security block and
command code. The example fixes those fields for a one-byte payload.
Calculate the ciphertext size before assembling your own prefix. A 16-byte
plaintext needs 32 bytes of ciphertext because padding adds a full block.

Keep send and receive operations in wire order. A failed authentication
clears the session. Let `OsdpError` terminate the exchange and establish a
new channel. The context managers release both sessions.
