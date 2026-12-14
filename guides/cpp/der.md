<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Construct a tiny_crypto::der::algorithm result and give the reader the complete DER sequence, including its tag and length.

```cpp
auto status = tiny_crypto::der::read_algorithm_identifier(encoded, algorithm);
```

The decoded views borrow the sequence. Resolve the algorithm and validate its parameters against the consuming protocol before dispatching to a verifier.

See the [C++ reference](/cpp/#tlv-framing-and-der-values) for the surrounding API.
