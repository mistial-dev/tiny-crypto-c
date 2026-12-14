<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

Enable `gzip-decode` for the caller-owned decoder. Size the destination for the largest complete result your application accepts across all members. The decoder uses that same memory for DEFLATE history.

## Bound memory and work

This example accepts up to 4096 decoded bytes. Supply a work limit appropriate to your input and device. On a small MCU, place the workspace and output in long-lived storage if a local allocation exceeds the stack budget.

```rust
use tiny_crypto_rust::gzip::{WorkBudget, Workspace};

let mut workspace = Workspace::new();
let mut work = WorkBudget::new(limit);
let mut output = [0u8; 4096];
let decoded = workspace.decode(compressed, &mut output, &mut work)?;
```

## Keep the verified slice

Read only `decoded`. Its lifetime follows the output buffer, so the workspace can be reused for a different destination. A malformed member or exhausted limit clears the output. The decoder checks each member's CRC and original size. For a compressed certificate, follow decompression with [certificate validation](/rust/validation/).
