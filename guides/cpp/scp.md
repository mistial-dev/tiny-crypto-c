<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Exchange an encrypted SCP03 command and response in C++

Use one session object per peer. The host checks the card proof before
it can send EXTERNAL AUTHENTICATE. The card checks the host's command,
then the host processes the returned status word. Level `0x33` protects
both directions. These keys and challenges are public test inputs.

## Authenticate both peers

Save this program as `channel.cpp`. Storage precedes the session objects
so their destructors can clear it. Keep each command's backing bytes
unchanged until the receiving side has consumed them.

```cpp
#include <tiny_crypto/scp.hpp>
#include <cstddef>

int main()
{
    using namespace tiny_crypto;
    const uint8_t enc[] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    const uint8_t mac[] = {16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31};
    const uint8_t h[] = {0,1,2,3,4,5,6,7}, c[] = {8,9,10,11,12,13,14,15};
    const TC_SCP03_configuration config = {0x60, {enc,16}, {mac,16}};
    const TC_SCP03_challenges challenges = {{h,8},{c,8}};
    alignas(std::max_align_t) uint8_t hs[256]{}, cs[256]{};
    SCP03CardSession card;
    SCP03HostSession host;
    uint8_t proof[8], wire[32], plain[32];
    const uint8_t expected[] = {0x6e,0x3e,0x56,0x09,0x16,0x76,0x3f,0xaa};
    bytes peer{};
    if (card.begin({cs,sizeof cs}, config, challenges, {proof,8}, peer) != TC_SCP_OK ||
        ct_equal(peer, {expected,8}) != TC_OK)
        return 1;
    {
        SCP03HostSession rejected;
        proof[0] ^= 1;
        if (rejected.begin({hs,sizeof hs}, config, challenges, peer) != TC_SCP_INVALID)
            return 2;
        proof[0] ^= 1;
    }

    const buffer out{wire,sizeof wire}, work{plain,sizeof plain};
    scp_command auth{}, protected_command{}, decoded{};
    if (host.begin({hs,sizeof hs}, config, challenges, peer) != TC_SCP_OK ||
        host.external_authenticate(0x84, 0x33, out, auth) != TC_SCP_OK ||
        card.accept_external_authentication(auth) != TC_SCP_OK ||
        host.finish_external_authentication(0x9000) != TC_SCP_OK)
        return 3;

    const uint8_t query[] = {'q','u','e','r','y'};
    const scp_command request = {0xc7,0xca,0,0,{query,sizeof query}};
    size_t n = 0;
    if (host.protect(request, out, protected_command, n) != TC_SCP_OK ||
        card.unprotect(protected_command, work, decoded) != TC_SCP_OK ||
        decoded.cla != request.cla || decoded.ins != request.ins ||
        decoded.p1 != request.p1 || decoded.p2 != request.p2 ||
        ct_equal(decoded.data, request.data) != TC_OK)
        return 4;

    const uint8_t reply[] = {1,2};
    if (card.protect_response({reply,2}, 0x9000, out, n) != TC_SCP_OK ||
        host.unprotect_response({wire,n}, 0x9000, work, n) != TC_SCP_OK ||
        ct_equal({plain,n}, {reply,2}) != TC_OK)
        return 5;
    return 0;
}
```

The `peer` view points into `proof`. Flipping a bit in that array
changes what the test host receives. The second flip restores the
original bytes for the real exchange in this test. The separate
`rejected` session goes out of scope before the host reuses `hs`.

## Run the exchange

Use the full target for this in-memory test. A host-only deployment can
select the SCP03 host, S8 and AES-128 features in [configuration](/configuration/).

```sh
cmake -S . -B build-scp -DTINY_CRYPTO_TARGET=full -DTINY_CRYPTO_BUILD_TESTS=OFF -DCMAKE_INSTALL_LIBDIR=lib
cmake --build build-scp
cmake --install build-scp --prefix "$PWD/build-scp/install"
c++ -std=c++11 -Ibuild-scp/install/include channel.cpp build-scp/install/lib/libtiny-crypto-c.a -o build-scp/channel
./build-scp/channel
```

A zero exit confirms that the modified proof failed, the original proof
passed and the application recovered both messages. With a physical card,
use fresh challenges and pass through the card's status word. If transport
fails after sending a command, discard the session and authenticate again.
