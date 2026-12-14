<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Protect a PIV exchange in Python

A PIV session keeps the command and response counters together. After
`protect`, the session waits for the reply. Call `unprotect` before sending
the next command. If transport fails and you cannot tell whether the card
received the command, clear the session and start again.

## Establish the session

Choose the suite negotiated with the card. CS2 uses P-256 with a 65-byte
public point and a 16-byte nonce. CS7 uses P-384 with a 97-byte public
point and a 24-byte nonce. Both take an eight-byte host identifier.

Call `begin` with the suite and host identifier. The operating system
supplies fresh randomness by default. Include the returned public point
and the host identifier in the key establishment request.

[Check the card certificate](/python/piv-cvc/) before calling `finish`.
Use the public point from that verification together with the exact
certificate bytes, nonce, confirmation cryptogram and control byte
from the response. A successful confirmation means the card and reader
derived matching keys. Use `peer_matches` to check which certificate
was bound to the session.

## Replay two synthetic commands

Run this program from the repository root with the [full Python build](/python/api/)
and pass the library path as the first argument. The fixture pins a public
point and certificate for a simulated card. Its fixed scalar reproduces
the published answers. **Keep the fixed scalar in tests.** For a live
exchange, omit the `entropy` argument.

The first command has an empty body. Its tag still matters because the
next command depends on this exchange. The second command carries a
five-byte data object. The expected response contains the text
`PIV response`.

```python
import sys
from pathlib import Path
from tiny_crypto import Crypto, PivSmAuthenticationError, PivSmState, PivSmSuite

crypto = Crypto(sys.argv[1])
fixture = Path("tests/vectors/piv/synthetic/sm/p256.txt")
(point, cvc, nonce, confirmation, first_tag, first_reply,
 expected_ciphertext, expected_tag, reply, reply_tag) = map(
    bytes.fromhex, fixture.read_text().splitlines()
)

def synthetic_scalar(length):
    return (1).to_bytes(length, "big")

with crypto.piv_sm() as session:
    session.begin(PivSmSuite.CS2, bytes(8), entropy=synthetic_scalar)
    session.clear()
    if session.state != PivSmState.IDLE:
        raise RuntimeError("Cancelled handshake still active")

    session.begin(PivSmSuite.CS2, bytes(8), entropy=synthetic_scalar)
    altered = bytes([confirmation[0] ^ 1]) + confirmation[1:]
    try:
        session.finish(cvc, nonce, altered, card_control=0, authenticated_key=point)
    except PivSmAuthenticationError:
        if not (session.state == PivSmState.IDLE):
            raise RuntimeError("Failed confirmation left a live session")
    else:
        raise AssertionError("Accepted altered key confirmation")

    public_key = session.begin(PivSmSuite.CS2, bytes(8), entropy=synthetic_scalar)
    if not (public_key == point):
        raise RuntimeError("Unexpected synthetic public key")
    session.finish(cvc, nonce, confirmation, card_control=0, authenticated_key=point)
    if not (session.peer_matches(cvc)):
        raise RuntimeError("Wrong peer certificate")

    header = bytes.fromhex("0c 20 00 80 80") + bytes(11)
    empty = session.protect(b"", prefix=header, suffix=b"")
    if not (empty.tag == first_tag and empty.ciphertext == b""):
        raise RuntimeError("Unexpected first command")
    status = bytes.fromhex("99 02 90 00")
    body = session.unprotect(b"", first_reply, prefix=b"", suffix=status)
    if not (body == b"" and session.state == PivSmState.READY):
        raise RuntimeError("Unexpected first response")

    header = bytes.fromhex("0c cb 3f ff 80") + bytes(11)
    data = bytes.fromhex("5c 03 5f c1 02")
    if not (session.ciphertext_size(len(data)) == 16):
        raise RuntimeError("Unexpected padded length")
    envelope = bytes.fromhex("87 11 01")
    command = session.protect(data, prefix=header + envelope, suffix=bytes.fromhex("97 01 00"))
    if not (command.ciphertext == expected_ciphertext and command.tag == expected_tag):
        raise RuntimeError("Unexpected protected command")
    text = session.unprotect(reply, reply_tag, prefix=envelope, suffix=status)
    if not (text == b"PIV response"):
        raise RuntimeError("Unexpected response text")
    print(text.decode("ascii"))
```

## Identify the bytes covered by the tag

The library authenticates the prefix, ciphertext and suffix in that
order. Supply the bytes surrounding the ciphertext. The library inserts
the ciphertext once. The command prefix includes the padded command
header. Here `87 11 01` introduces 17 bytes, a one-byte indicator and
16 bytes of ciphertext. Recalculate the length when the payload changes.

The suffix `97 01 00` requests the response length. In the reply,
`99 02 90 00` carries the status. For a live card use the bytes it sent
and interpret the status only after `unprotect` succeeds. A failed tag
raises `PivSmAuthenticationError` and ends the session. Leaving the
`with` block wipes the native storage.
