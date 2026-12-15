# SPDX-License-Identifier: GPL-2.0-or-later
"""Check rendered URLs and fragments after Starlight assigns heading IDs."""
from html import unescape
from pathlib import Path
import re
from urllib.parse import unquote, urljoin, urlsplit

pages = {}
links = {}
for page in Path("dist").rglob("index.html"):
    if page.is_relative_to("dist/rustdoc"):
        continue
    route = "/" + page.relative_to("dist").as_posix().removesuffix("index.html")
    html = page.read_text()
    pages[route] = set(re.findall(r'\bid="([^"]+)"', html))
    for href in set(re.findall(r'<a\s[^>]*?href="([^"]+)"', html)):
        url = urlsplit(urljoin(route, unescape(href)))
        if (not url.netloc and not url.scheme) or url.netloc == "tiny-crypto.mistial.dev":
            links.setdefault((unquote(url.path), unquote(url.fragment)), route)
if len(pages) != len(list(Path("src/content/docs").rglob("*.md"))):
    raise SystemExit("Rendered page count differs from source")
errors = []
for (dest, anchor), source in links.items():
    if dest in ("/rustdoc/tiny_crypto_rust/", "/rustdoc/tiny_crypto_host/") and (Path("dist") / dest[1:] / "index.html").is_file():
        continue
    if dest not in pages or (anchor and anchor not in pages[dest]):
        errors.append(f"{source} -> {dest}#{anchor}")
# A valid anchor can still land on the wrong program after examples move.
index = Path("src/content/docs/c/operations.md").read_text()
examples = re.findall(r"\[`(TC_\w+)`\]\((/c/[^)]+/#example-\d+)\)", index)
rendered = Path("dist/c/operations/index.html").read_text()
if not examples:
    raise SystemExit("C function index has no linked examples")
blocks = {}
for name, url in examples:
    route, anchor = url.split("#")
    if route not in blocks:
        html = (Path("dist") / route.strip("/") / "index.html").read_text()
        blocks[route] = {}
        pieces = re.split(r'id="(example-\d+)"', html)
        for key, fragment in zip(pieces[1::2], pieces[2::2]):
            code = re.search(r'<pre data-language="c">(.*?)</pre>', fragment, re.S)
            if code:
                blocks[route][key] = set(re.findall(r"\bTC_\w+\b", re.sub(r"<[^>]+>", "", code[1])))
    if name not in blocks[route].get(anchor, set()):
        errors.append(f"{name} missing from {url}")
    if not re.search(rf'href="{re.escape(url)}"><code[^>]*>{name}</code>', rendered):
        errors.append(f"Missing index link for {name}")
print(f"{len(examples)} C function links checked against rendered examples")
if errors:
    raise SystemExit("\n".join(sorted(errors)))
print(f"{len(pages)} pages, {len(links)} distinct internal links")
