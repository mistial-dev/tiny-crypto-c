<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Test an SCP03 command exchange in Python

`tiny_crypto_scp03` exposes host and card sessions. This example runs both
sides in memory, using the repository's fixed test challenges and public test
keys. It protects a command and checks the recovered data.

Use the [full Python build](/python/api/). From the repository root, run
`python scp.py "$LIB"` with the following script.

```python
import sys
from tiny_crypto_scp03 import Command, Configuration, Scp03

scp = Scp03(sys.argv[1])
config = Configuration(0x60, bytes(range(16)), bytes(range(16, 32)))
challenges = bytes(range(8)), bytes(range(8, 16))
card, cryptogram = scp.begin_card(config, *challenges)
with card, scp.begin_host(config, *challenges, cryptogram) as host:
    command = host.external_authenticate(0x84, 0x03)
    card.accept_external_authentication(command)
    host.finish_external_authentication(0x9000)
    clear = Command(0xc7, 0xca, 0, 0, b"query")
    protected = host.protect_command(clear)
    if card.unprotect_command(protected) != clear:
        raise RuntimeError("Command mismatch")
print("SCP03 command verified")
```

## Keep session state in step

The simulated card accepts the command before the host processes the
success status. With a physical card, pass the status word returned by
the card to `finish_external_authentication`. The host must receive the
card's actual challenge and cryptogram and generate a fresh host challenge.

Security level `0x03` requests command authentication and encryption.
Response protection has its own lifecycle. Stop on `Scp03Error` and close
the sessions before starting a new exchange.
