# Tiny-Crypto documentation

[Read the guides](https://tiny-crypto.mistial.dev/). This independent branch
holds the Starlight project, binding articles and browser checks. The library
checkout supplies its package READMEs and reference manuals.

## Build locally

From the library checkout, use Node.js 24, Python 3.12 and Chrome.

```sh
git worktree add ../tiny-crypto-site gh-pages
library="$PWD"
cd ../tiny-crypto-site
npm ci --ignore-scripts --no-audit --no-fund
python3 prepare.py "$library"
npm run build
python3 links.py
npm run check
npm run preview
```

## Add an operation

Add the short calls to `topics.py` and write a guide per supported language.
C articles come from the library's `docs/`. C++ and Rust reuse reference
sections or snippets through `cpp_guides.py` and `rust_guides.py`. Put
standalone walkthroughs in `guides/<language>/<operation>.md`. Update the
native-only list in `prepare.py` when Python and .NET gain matching calls.

## Publish

Pull requests build the proposed library revision. Pushes to master publish
the merged revision. A push to gh-pages rebuilds the site against master
or the pinned 3.0 preview while the family guides await merge. GitHub Pages
serves the generated artifact. Keep the lockfile here and the build output
in the artifact.
