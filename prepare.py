# SPDX-License-Identifier: GPL-2.0-or-later
"""Build Starlight content from a library checkout and binding guides."""

import json
from pathlib import Path
import posixpath
import re
import subprocess
import sys

import cpp_guides
import rust_guides
from topics import TOPICS, FAMILY_TOPICS, LANGUAGE_TOPICS

LIB = Path(sys.argv[1]).resolve()
REV = subprocess.check_output(["git", "-C", LIB, "rev-parse", "HEAD"], text=True).strip()
REPO = "https://github.com/mistial-dev/tiny-crypto-c"
OUT = Path("src/content/docs")
LANG = {"c": "C", "cpp": "C++", "rust": "Rust", "python": "Python", "dotnet": ".NET"}
OPS = sorted([*TOPICS, "aes-kw"])
NATIVE = {"apdu", "drbg", "gzip", "piv-cvc", "piv-sm", "x509-crypto", "x509-store"}
docs = {p.stem: p.read_text() for p in (LIB / "docs").glob("*.md")}
unknown = docs.keys() ^ (set(OPS) | FAMILY_TOPICS | LANGUAGE_TOPICS)
if unknown:
    raise ValueError(f"Classify missing or new guides: {unknown}")

routes = {f"docs/{s}.md": s.replace(".", "-") for s in docs}
routes.update({"README.md": "index", "docs/README.md": "guide",
               "docs/README-C.md": "c", "docs/rust.md": "rust-guide",
               "bindings/rust/README.md": "rust", "bindings/dotnet/README.md": "dotnet"})
titles = {}


def resolve(url, source, language):
    url = url.replace("https://tiny-crypto.mistial.dev/", "/", 1)
    if url.startswith(("#", "mailto:")):
        return url
    if url.startswith(REPO + "/blob/master/"):
        url = url.split("/blob/master/", 1)[1]
        source = ""
    if "://" in url:
        return url
    path, _, fragment = url.partition("#")
    file = posixpath.normpath(posixpath.join(posixpath.dirname(source), path)).lstrip("/")
    slug = routes.get(file)
    if slug is None:
        if path.startswith("/"):
            slug = path.strip("/")
        else:
            kind = "tree" if path.endswith("/") else "blob"
            return f"{REPO}/{kind}/{REV}/{file}" + ("#" + fragment if fragment else "")
    if slug in OPS:
        if fragment:
            slug = "c/" + slug
        elif language and (slug not in NATIVE or language in ("c", "cpp", "rust")):
            slug = language + "/" + slug
    base = "/" if slug in ("index", "") else f"/{slug}/"
    return base + ("#" + fragment if fragment else "")


def write(slug, text, source="", language="", links=""):
    text = re.sub(r"^<!-- .*?-->\s*|^\[!\[.*$", "", text, flags=re.M).strip()
    title, body = text.split("\n", 1)
    if not title.startswith("# ") or slug in titles:
        raise ValueError((slug, title))
    titles[slug] = title[2:].replace("`", "")
    parts = re.split(r"(^```.*?^```[^\n]*)", body, flags=re.M | re.S)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"(\]\(|^\[[^\]]+\]: +)([^\s)]+)",
                          lambda m: m[1] + resolve(m[2], source, language), parts[i], flags=re.M)
    page = OUT / (slug + ".md")
    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(f"---\ntitle: {json.dumps(titles[slug])}\n---\n\n{links}\n\n"
                    + "".join(parts).strip() + "\n")


def operation(stem):
    langs = list(LANG)[:3] if stem in NATIVE else list(LANG)
    title = docs[stem].split("\n# ", 1)[1].splitlines()[0]
    title = {"examples": "Hash a message", "api": "Buffers and results"}.get(stem, title)
    choices = {l: f"[{LANG[l]}](/{l}/{stem}/)" for l in langs}
    overview = f"# {title}\n\n" + " · ".join(choices.values())
    if stem in TOPICS:
        samples = TOPICS[stem]
        if set(samples) != set(langs):
            raise ValueError(f"Check language coverage for {stem}")
        overview += '\n\n## Compare calls\n\n:::code-tabs{sync="language"}\n'
        for lang in langs:
            lexer = "csharp" if lang == "dotnet" else lang
            overview += f'\n```{lexer} label="{LANG[lang]}"\n{samples[lang][2]}\n```\n'
        overview += "\n:::\n\n## Guides\n\n"
        for lang in langs:
            overview += f"- {choices[lang]} · {samples[lang][0]}\n"
    else:
        overview += "\n\nChoose a guide to wrap a key, unwrap it and handle an integrity failure."
    write(stem, overview)
    source = f"docs/{stem}.md"
    for lang in langs:
        links = [f"[{LANG[lang]} guides](/{lang}/)", f"[All examples](/{stem}/)"]
        links.extend(link for key, link in choices.items() if key != lang)
        if lang == "c":
            text = docs[stem]
        elif stem in ("an10922", "aes-kw") or lang in ("python", "dotnet"):
            text = Path(f"guides/{lang}/{stem}.md").read_text()
        else:
            body = cpp_guides.article(stem, docs) if lang == "cpp" else rust_guides.GUIDES[stem]
            text = f"# {title} in {LANG[lang]}\n\n{body}"
        write(f"{lang}/{stem}", text, source, lang, " · ".join(links))


def group(label, items, collapsed=True):
    return dict(label=label, items=list(items), collapsed=collapsed)


for page in OUT.rglob("*.md"):
    page.unlink()
for stem in OPS:
    operation(stem)
sidebar = [group("Tiny-Crypto", ["guide", *LANG], False), group("Compare examples", OPS)]
for file, slug in routes.items():
    if slug in OPS:
        continue
    text = (LIB / file).read_text()
    if slug in LANG:
        items = [f"{slug}/{s}" for s in OPS if f"{slug}/{s}" in titles]
        sidebar.append(group(LANG[slug], [dict(slug=item, label=titles[item.split("/")[1]]) for item in items]))
        text += "\n\n## Operation guides\n\n"
        for item in items:
            text += f"- [{titles[item.split('/')[1]]}](/{item}/)\n"
    write(slug, text, file, slug if slug in LANG else "",
          "[Browse operation guides](#operation-guides)" if slug in LANG else "")
sidebar.append(group("Reference", sorted(titles.keys() - set(OPS) - LANG.keys()
                                        - {"index", "guide"} - {k for k in titles if "/" in k})))
Path("navigation.json").write_text(json.dumps(sidebar, indent=2))
print(f"{len(titles)} pages from {REV}")
