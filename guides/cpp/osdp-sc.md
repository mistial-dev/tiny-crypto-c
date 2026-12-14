<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

In an OSDP Secure Channel, the access controller (ACU) sends a command
and the peripheral device (PD) replies. Each side authenticates the frame
prefix, including the packet length. Compute the padded payload size
before writing that length. Use `size_t` for both `length` and `padded`.

```cpp
auto status = tiny_crypto::osdp_ciphertext_size(length, padded);
```

After `TC_OSDP_SC_OK`, reserve `padded` bytes for the ciphertext. The
three-byte payload in the test fills a 16-byte encrypted block. Add room
for the prefix, four-byte authentication tag and packet trailer before
writing the frame length. A 16-byte payload needs a full extra block of
padding.

The test runs both roles with a public installation key and fixed
challenges. Use provisioned device keys and fresh challenges for normal
operation. After the handshake, the peripheral's attempt to send first
returns `TC_OSDP_SC_STATE`. The controller must send the command first.
Keep each session alive for its own side of the exchange.

See the [C++ reference](/cpp/#one-shot-functions) for the surrounding API.
