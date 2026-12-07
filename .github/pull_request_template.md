<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

<!-- markdownlint-disable-next-line MD041 -->

## What changed

Describe the problem and how the change solves it. Name any public API, build option, or
behavior that callers need to know about.

## Verification

List both full-suite commands and results. Include the binding checks, feature selections,
vectors, and platforms exercised. For FFI changes, cover enabled and disabled feature
configurations. Record any required hardware run separately from host results.

- [ ] Ran `make test-full` and the full extended Rust suite before submitting this PR.
- [ ] Checked API and behavior parity across affected C, C++, Rust, and FFI clients.
- [ ] Added or updated focused tests without duplicating existing coverage.

## AI assistance

List each AI tool and model used in this contribution, or write `None`. Include the same
disclosure in the commit body as a separate `AI assistance: ...` line for each tool/model.
Do not use AI `Co-authored-by` trailers.

## Review focus

Call out security assumptions, compatibility changes, or measured flash and RAM changes.
Mention related changes in [tiny-AES-c] or [tiny-DES-c] when they apply.

______________________________________________________________________

[Bounded Contribution Policy](../CODE_OF_CONDUCT.md)

[tiny-aes-c]: https://github.com/mistial-dev/tiny-AES-c
[tiny-des-c]: https://github.com/mistial-dev/tiny-DES-c
