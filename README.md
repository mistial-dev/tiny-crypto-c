# Tiny-Crypto documentation

[Read the guides](https://tiny-crypto.mistial.dev/). This independent branch
holds the Starlight project, binding articles and browser checks. The library
checkout supplies its package READMEs and reference manuals.

## Build locally

From the library checkout, use Node.js 24, Python 3.12, stable Rust, CMake, Clang, the .NET 8 SDK and Chrome.

```sh
git worktree add ../tiny-crypto-site gh-pages
library="$PWD"
cd ../tiny-crypto-site
npm ci --ignore-scripts --no-audit --no-fund
python3 prepare.py "$library"
npm run build
python3 rust_reference.py "$library"
python3 links.py
python3 -m unittest test_verify_site
python3 verify_site.py
npm run check
npm run preview
```

## Check the language examples

Run the following commands from the site worktree with `library` set to the
library checkout. The native runner uses the installed static library. Python
and .NET load the shared library from the same build.

```sh
work=$(mktemp -d)
cmake -S "$library" -B "$work/native" -DTINY_CRYPTO_BUILD_TESTS=OFF \
  -DCMAKE_BUILD_TYPE=Release -DTINY_CRYPTO_BUILD_FFI=ON \
  -DTINY_CRYPTO_AES_DYNAMIC_CMAC_VERIFY_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_COUNTER_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_FEEDBACK_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_AES_CMAC_KDF_PIPELINE_WIDTHS=128-192-256 \
  -DTINY_CRYPTO_TLV_ENCODE_PROFILES=all-enabled -DTINY_CRYPTO_TARGET=full \
  -DTINY_CRYPTO_AES_ENABLE_KW=ON -DCMAKE_INSTALL_LIBDIR=lib \
  -DTINY_CRYPTO_FOOTGUN_SINGLE_DES=ON -DTINY_CRYPTO_FOOTGUN_RSA_RAW=ON \
  -DTINY_CRYPTO_FOOTGUN_EAX_PRIME=ON
cmake --build "$work/native" --parallel
cmake --install "$work/native" --prefix "$work/install"
ext=so
if [ "$(uname -s)" = Darwin ]; then ext=dylib; fi
python3 native_examples.py "$library" "$work/install"
python3 python_examples.py "$library" "$work/native/libtiny-crypto-c-ffi.$ext"
python3 dotnet_examples.py "$library" "$work/native/libtiny-crypto-c-ffi.$ext"
python3 rust_examples.py "$library" "$work/native"
```

Each C# block runs independently. In Python, a block that reads the library path
from `sys.argv[1]` starts a program. Subsequent fragments run in order in that
program. The Rust runner uses each tutorial’s Cargo features and `crypto.toml`
settings. The X.509 store chapter also runs a separate host client against
the same native library as Python and .NET.

The build turns on three footgun switches for the guides whose subject needs
them: one-key DES (`des`), raw RSA (`rsa`) and EAX-prime (`aead`). Every other
example and every reader build recipe leaves all switches off. A Rust guide
names the matching `footgun-` feature in its `--features` line.

## Add an operation

Group operations by task in `catalog.py`. Put each language's walkthrough in
`guides/<language>/<operation>.md`. The generator also reads the C manuals
and selected examples from the C++ test suite. Every task page needs a code
block in its own language. The C index links each function to the first code
block that calls it directly. For functions passed as arguments, the index
links the first reference. The build reports those counts separately.

Add standalone tutorials to `TUTORIALS` and list the operations their programs
must cover in `EXAMPLE_TASKS` in `prepare.py`. The key derivation runners
compare program output to the published test values. The hash runners compare
eight printed results with Python’s `hashlib`. The HKDF runner checks five
42-byte outputs with Python’s `hmac` using the inputs from RFC 5869 Appendix A.1.
For streaming AES-GCM, the runners compare the entire ciphertext, the tag
and its eight-byte prefix with [NIST example 4](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf).
The MAC examples check [NIST AES-CMAC example 2](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf)
at all three key widths, plus separate Triple DES CMAC and retail MAC results.
Each language runner checks that the eight-byte-tag CCM and EAX cases ran
exactly once. The C index requires examples for every operation in the
completed headers listed in `native.py`. Add each header there once the guides
cover all its operations.

Run the example, link and browser checks. Every build requires all five
language sections. The PIV secure messaging programs use the synthetic
exchange in `tests/vectors/piv/synthetic/sm/` to check key confirmation
and protected traffic.

## Maintain the guide directory

Write a task summary for each language in `descriptions.py`. Name the language,
the API or input the reader will use, and the result they can check. The same
summary introduces the chapter. Add a practical check and related chapter
in `editorial.py`. Application guides and the standards index live in `articles/`.

The build checks the generated routes against the rendered files and sitemap.
Keep `baseline.json` as a record of published routes. Add new routes after
publication. Review any intentional removal separately.

## Publish

A push to gh-pages builds against master. Master calls the workflow pinned
in its own `.github/workflows/pages.yml`. Update that pin when changing the
workflow. Pull requests build and verify the proposed revision.

Only a current pair of branch tips can deploy. After deployment the workflow
runs `python3 verify_site.py --live` with the matching `site-report.json`.
To repeat that check, download the run's site-verification artifact and run
the command inside the extracted directory.

If verification fails, inspect the reported URL and source revisions. For a
broken deployment revert the responsible change on its source branch, update
the workflow pin if needed and confirm the recovery run passes the live check.
