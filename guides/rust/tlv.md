<!-- SPDX-FileCopyrightText: Mistial Dev -->

<!-- SPDX-License-Identifier: GPL-2.0-or-later -->

# Read and write TLV records in Rust

Choose a `tiny_crypto_rust::tlv` encoding according to your protocol. `Iso7816` handles card objects. `Der` and `Ber` handle ASN.1 framing. A typed [DER reader](/rust/der/) can check the contents after framing.

## Write and read one card object

From the directory containing `tiny-crypto-c`, create a sibling application.

```sh
cargo new card-object
cd card-object
cargo add --path ../tiny-crypto-c/bindings/rust/safe --features tlv-read-der
```

Save the remaining operations in `crypto.toml` beside `Cargo.toml`.

```toml
schema = 1
select = [
  "tlv-encode-iso7816", "tlv-read-iso7816",
  "tlv-header-der", "tlv-tree-der",
  "tlv-cursor-der", "tlv-walk-der", "tlv-stream-der",
  "tlv-header-ber", "tlv-read-ber", "tlv-tree-ber",
]
```

Copy one program at a time into `src/main.rs` and run the same command for each.

```sh
TINY_CRYPTO_CONFIG="$PWD/crypto.toml" cargo run
```

The first program tries a three-byte destination. The retry produces
`53 02 01 02`. The tag is `53`, the length is `02`, and `01 02` is the
two-byte value. The encoder leaves the unused capacity untouched.

```rust
use tiny_crypto_rust::{
    tlv::{Iso7816, Limits},
    Error,
};

fn main() -> Result<(), Error> {
    let tag = &[0x53];
    let value = &[0x01, 0x02];
    let required = Iso7816::encoded_len(tag, value.len())?;
    assert_eq!(required, 4);
    let mut output = [0xa5; 8];
    assert_eq!(
        Iso7816::encode(tag, value, &mut output[..3]),
        Err(Error::Limit)
    );
    assert_eq!(output, [0xa5; 8]);

    let encoded = Iso7816::encode(tag, value, &mut output)?;
    assert_eq!(encoded, &[0x53, 0x02, 0x01, 0x02]);
    let limits = Limits {
        max_input: 8,
        max_value: 2,
        max_elements: 1,
        max_depth: 1,
    };
    let element = Iso7816::read(encoded, limits)?;
    assert_eq!(element.encoded(), encoded);
    assert_eq!(element.value(), value);
    assert_eq!(&output[required..], &[0xa5; 4]);
    Ok(())
}
```

For a card-only [application build](/rust-reference/#application-builds),
keep just `tlv-encode-iso7816` and `tlv-read-iso7816`. Give the encoder the
complete tag and the unframed value. For a constructed element, encode the
children first and pass their concatenated bytes as the value. Send only
the returned prefix.

## Read a prefix, check a child and locate the next object

Suppose you receive `30 03 04 01 41 05 00` in two reads. The first two
bytes already tell you that a sequence (`30`) contains three bytes (`03`).
When the rest arrives, those three bytes describe an octet string
(`04`) holding one byte (`01`), the letter A (`41`). The final `05 00`
encodes a separate NULL object.

`read` checks the outer boundary. `read_tree` also checks whether every
child fits inside its parent. The example changes the child length to two
while leaving only one byte available. Only the tree reader catches that
mistake.

```rust
use tiny_crypto_rust::{
    tlv::{Ber, Der, Frames, Limits, TagClass},
    Error,
};

fn main() -> Result<(), Error> {
    let bytes = [0x30, 0x03, 0x04, 0x01, 0x41, 0x05, 0x00];
    let limits = Limits {
        max_input: 7,
        max_value: 5,
        max_elements: 3,
        max_depth: 2,
    };
    let header = Der::read_header(&bytes[..2], limits)?;
    assert_eq!(header.tag(), &[0x30]);
    assert_eq!(header.class(), TagClass::Universal);
    assert_eq!(header.number(), 16);
    assert!(header.is_constructed());
    assert_eq!(header.encoded_len(), 2);
    assert_eq!(header.value_len(), Some(3));

    let mut frames = Frames::<2>::new();
    let first = Der::read(&bytes, limits)?;
    let tree = Der::read_tree(&bytes, limits, &mut frames)?;
    assert_eq!(tree, first);
    assert_eq!(tree.encoded(), &bytes[..5]);
    assert_eq!(tree.value(), &[4, 1, b'A']);
    let child = Der::read(tree.value(), limits)?;
    assert_eq!(child.value(), b"A");

    let rest = &bytes[tree.encoded().len()..];
    let next = Der::read(rest, limits)?;
    assert_eq!(next.header().tag(), &[5]);
    assert!(next.value().is_empty());
    assert_eq!(next.encoded().len(), rest.len());

    let malformed = [0x30, 0x03, 0x04, 0x02, 0x41];
    assert!(Der::read(&malformed, limits).is_ok());
    assert_eq!(
        Der::read_tree(&malformed, limits, &mut frames),
        Err(Error::Invalid)
    );

    let indefinite = [0x30, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00];
    let prefix = Ber::read_header(&indefinite[..2], limits)?;
    assert_eq!(prefix.value_len(), None);
    assert_eq!(Ber::read(&indefinite, limits), Err(Error::Unsupported));
    let sequence = Ber::read_tree(&indefinite, limits, &mut frames)?;
    assert_eq!(sequence.value(), tree.value());
    assert_eq!(sequence.encoded(), indefinite);
    assert_eq!(
        Der::read_tree(&indefinite, limits, &mut frames),
        Err(Error::Invalid)
    );
    Ok(())
}
```

A BER length byte of `80` means the end of this sequence is marked by
`00 00`. Its value length is unknown at the header, so `value_len()`
returns `None`. The tree reader locates the matching end marker.
`encoded()` includes those two bytes and `value()` leaves them out.
Choose BER only when the format permits it. A DER reader rejects this
encoding.

Advance by the complete encoded length to find the next sibling. If the
format requires exactly one object, check that its encoded length equals
the input length. The returned slices borrow the input, so you can reuse
`frames` immediately while you inspect them.

## Visit siblings and process a byte at a time

Now the octet string holds two letters, A and B. The sequence length
grows from three to four. There are still two top-level elements.

| Bytes | Meaning |
| --- | --- |
| `30 04` | A sequence containing four bytes |
| `04 02 41 42` | Its only child, an octet string containing AB |
| `05 00` | A second root, NULL with an empty value |

Use a cursor when you know which parent to open. Each child cursor has
its own element budget. To check every level against a single budget,
walk the field. Both a walk and a stream report a begin and a close for
each element, including the empty NULL. The stream can split a primitive
value across callbacks, so collect the pieces in order.

The program checks the same field three ways. It then removes the final
length byte. At that point the reader has already received AB, yet the
field is incomplete. Wait for the walk or `finish` to succeed before you
use the collected bytes.

```rust
use tiny_crypto_rust::{
    tlv::{Der, Event, EventKind, Frames, Limits, Progress},
    Error,
};

#[derive(Default, Debug, PartialEq)]
struct Record {
    begins: usize,
    closes: usize,
    value: Vec<u8>,
}

impl Record {
    fn collect(&mut self, event: Event<'_>) {
        match event.kind {
            EventKind::Begin(_) => self.begins += 1,
            EventKind::Value => self.value.extend_from_slice(event.bytes),
            EventKind::Close => self.closes += 1,
        }
    }
}

fn main() -> Result<(), Error> {
    let bytes = [0x30, 4, 4, 2, b'A', b'B', 5, 0];
    let limits = Limits {
        max_input: bytes.len(),
        max_value: 4,
        max_elements: 3,
        max_depth: 2,
    };

    let mut roots = Der::cursor(&bytes, limits)?;
    let sequence = roots.next().transpose()?.ok_or(Error::Invalid)?;
    assert_eq!(sequence.header().tag(), &[0x30]);
    let mut children = roots.children(&sequence)?;
    let child = children.next().transpose()?.ok_or(Error::Invalid)?;
    assert_eq!(child.header().tag(), &[4]);
    assert_eq!(child.value(), b"AB");
    assert!(children.next().transpose()?.is_none());
    let null = roots.next().transpose()?.ok_or(Error::Invalid)?;
    assert_eq!(null.encoded(), &[5, 0]);
    assert!(roots.next().transpose()?.is_none());

    let mut frames = Frames::<2>::new();
    let mut walked = Record::default();
    Der::walk(&bytes, limits, &mut frames, |event| walked.collect(event))?;
    assert_eq!((walked.begins, walked.closes), (3, 3));
    assert_eq!(walked.value, child.value());

    let mut streamed = Record::default();
    let mut decoder = Der::stream(limits, &mut frames)?;
    for chunk in bytes.chunks(1) {
        decoder.push(chunk, |event| streamed.collect(event))?;
    }
    decoder.finish()?;
    assert_eq!(streamed, walked);

    let mut partial = Der::stream(limits, &mut frames)?;
    assert_eq!(partial.push(&bytes[..7], |_| {})?, Progress::InElement);
    assert_eq!(partial.finish(), Err(Error::Invalid));
    println!("2 roots, 1 child, {}", String::from_utf8_lossy(&streamed.value));
    Ok(())
}
```

A cursor returns `None` at the end of a field and `Some(Err(...))` on
failure. Calling `transpose()?` propagates the error before you check
whether the element exists. Both `Progress::InElement` and
`Progress::AtBoundary` mean the decoder consumed the entire chunk.
Send each chunk once. A boundary can occur between the sequence and
NULL, before the end of the message.

The stream borrows `frames` until you finish or drop it. Its event bytes
can come from a temporary header buffer. Copy what you need before the
callback returns. Keep the callback free of panics because it runs inside
the native decoder. Check your results afterward, as the example does.

## Choose a traversal

| Task | Reader | Lifetime or limit |
| --- | --- | --- |
| Inspect a prefix | `read_header` | Read the tag and length before allocating a destination. |
| Read a single definite-length object | `read` | The element borrows the input. Require its encoded length to match the full input if trailing siblings are forbidden. |
| Visit siblings | `cursor` | Check each returned element and propagate errors through the last sibling. |
| Traverse nested values | `read_tree` or a walk | Supply `Frames<N>` for nesting scratch. |
| Process chunks | Stream decoder | Event bytes are borrowed for one callback. Wait for `finish` before using the collected result. |

The profile and operation are selected independently. For example, choose `tlv-tree-ber` for nested BER or `tlv-cursor-iso7816-zero-ff` for padded card data. Indefinite BER lengths require tree, walk or stream support. The padded ISO profiles skip padding between root elements.

## Set limits and check failure

Set `Limits` independently for input bytes, value bytes, element count and depth. A zero limit allows zero units. Propagate `Error::Limit` when the selected budget is exhausted. An invalid tag can return `Error::Invalid` even with sufficient output capacity. Complete framing still leaves schema, signature and trust checks to the application.

## Read with the installed host library

The [standalone Rust client](/rust/operations/) provides
`tlv::Profile::Der`, `Ber`, `Iso7816`, `Iso7816PadZero` and
`Iso7816PadZeroFf`. Call `profile.read_header(input, limits)`,
`profile.read(input, limits)` or `profile.read_tree(input, limits)`.
Use `tlv::ParseLimits` with the four bounds from the example and
`work: 0`. These readers charge no work units. The host provides scratch
space for at most 32 levels, even if you request a higher depth.

The returned `element.header.tag`, `element.encoded` and `element.value`
borrow the input. A partial header returns `TC_FFI_MORE`. Wait for more
bytes unless the message has already ended, in which case it is truncated.
An operation omitted from the installed profile returns `TC_FFI_UNSUPPORTED`.

For the last example, use `profile.cursor(input, limits)` and
`profile.children(sequence.encoded, limits)`. Both iterators report
errors through `next`. Use `profile.validate(input, limits)` to check
framing alone or `profile.walk(input, limits, visit)` to collect events.
The host allocates the stream workspace in `profile.stream(limits)?`.
Call `push` for each chunk and `finish` once. A host visitor returns
`Ok(())` to continue or `Err(tlv::SinkError)` to reject the message.
