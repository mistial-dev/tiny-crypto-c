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
        if not url.netloc and not url.scheme:
            links.setdefault((unquote(url.path), unquote(url.fragment)), route)
if len(pages) != len(list(Path("src/content/docs").rglob("*.md"))):
    raise SystemExit("Rendered page count differs from source")
errors = []
for (dest, anchor), source in links.items():
    if dest in ("/rustdoc/tiny_crypto_rust/", "/rustdoc/tiny_crypto_host/") and (Path("dist") / dest[1:] / "index.html").is_file():
        continue
    if dest not in pages or (anchor and anchor not in pages[dest]):
        errors.append(f"{source} -> {dest}#{anchor}")
if errors:
    raise SystemExit("\n".join(sorted(errors)))
print(f"{len(pages)} pages, {len(links)} distinct internal links")
