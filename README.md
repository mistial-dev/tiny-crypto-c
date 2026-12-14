# Tiny-Crypto documentation

[Read the guides](https://tiny-crypto.mistial.dev/). This independent branch
holds the Starlight project, binding articles and browser checks. The library
checkout supplies its package READMEs and reference manuals.

## Build locally

From the library checkout, use Node.js 24, Python 3.12, stable Rust, CMake, Clang and Chrome.

```sh
git worktree add ../tiny-crypto-site gh-pages
library="$PWD"
cd ../tiny-crypto-site
npm ci --ignore-scripts --no-audit --no-fund
python3 prepare.py "$library"
npm run build
python3 rust_reference.py "$library"
python3 links.py
npm run check
npm run preview
```

## Add an operation

Group operations by task in `catalog.py` and write a guide for each language.
C articles come from the library's `docs/`. The C++ pages reuse selected examples from the library test suite. Put
standalone walkthroughs in `guides/<language>/<operation>.md`. Run the browser and link checks. The default build rejects missing sections in any language. Use `--preview` to render a partial worktree with a list of gaps.

## Publish

Pull requests build the proposed library revision. Pushes to master publish
the merged revision. A push to gh-pages rebuilds the site against master
or the pinned 3.0 preview while the family guides await merge. GitHub Pages
serves the generated artifact. Keep the lockfile here and the build output
in the artifact.
