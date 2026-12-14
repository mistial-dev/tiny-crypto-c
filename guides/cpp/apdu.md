<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

An application protocol data unit (APDU) carries a command or a reply
between a reader and a smart card. A reply ends in a two-byte status
word. Strip the transport framing, then pass the remaining bytes, including
the status word, as `encoded`. Declare `tiny_crypto::apdu_response response{}`
to receive the decoded fields.

```cpp
auto status = tiny_crypto::apdu_response_read(encoded, response);
```

Check `status == TC_APDU_OK` before inspecting `response.sw`. The first
result tells you whether the reply was readable. The second tells you
what the card reported. In the example below, `53 00 90 00` carries two
bytes of data (`53 00`) followed by success (`9000`). The data points
into the receive buffer, so finish reading it before receiving the next reply.

When sending a command, call `apdu_command_size` with the same format
you pass to `apdu_command_encode`. The example needs nine bytes. Its
last byte, `00`, requests up to 256 reply bytes in short form. An
eight-byte destination returns `TC_APDU_LIMIT` and leaves the previous
`written` value in place. Send the encoded bytes only after success.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
