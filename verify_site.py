# SPDX-License-Identifier: GPL-2.0-or-later
"""Check the generated site over HTTP, then verify the same release on GitHub Pages."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from functools import partial
from html.parser import HTMLParser
from http.client import HTTPConnection, HTTPSConnection, HTTPException
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
from threading import Thread
import time
from urllib.parse import urlsplit
from xml.etree import ElementTree

ORIGIN = "https://tiny-crypto.mistial.dev"
RUSTDOC = ("/rustdoc/tiny_crypto_rust/", "/rustdoc/tiny_crypto_host/")
INDEX = "/sitemap-index.xml"
NS = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
REPORT = Path("site-report.json")
LANGUAGES = {
    "c": r"\bC(?:99)?\b(?![+#])",
    "cpp": r"\bC\+\+",
    "python": r"\bPython\b",
    "rust": r"\bRust\b",
    "dotnet": r"\bC#|\.NET\b",
}


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@contextmanager
def serve(dist):
    handler = partial(Handler, directory=str(dist))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def fetch(origin, path, status=200, mime=None):
    # A redirect is a broken sitemap entry even if its destination returns 200.
    connection = HTTPSConnection if origin == ORIGIN else HTTPConnection
    client = connection(urlsplit(origin).netloc, timeout=15)
    try:
        client.request("GET", path, headers={"User-Agent": "Tiny-Crypto-docs-verifier"})
        response = client.getresponse()
        if response.status != status:
            raise ValueError(f"{path} returned HTTP {response.status}, expected {status}")
        if mime and not response.headers.get_content_type().startswith(mime):
            raise ValueError(f"{path} returned {response.getheader('Content-Type')}, expected {mime}")
        if status == 200 and re.search(r"\b(noindex|none)\b", response.getheader("X-Robots-Tag", ""), re.I):
            raise ValueError(f"{path} blocks indexing in its response headers")
        data = response.read()
        if not data and status == 200:
            raise ValueError(f"{path} has no content")
        return data
    finally:
        client.close()


def unique(items, label):
    counts = Counter(items)
    duplicates = [value for value, count in counts.items() if count > 1]
    if not counts or duplicates:
        raise ValueError(f"{label} must be nonempty and unique. Duplicates: {duplicates[:5]}")
    return set(counts)


def compare(expected, actual, label):
    if actual != expected:
        raise ValueError(f"{label} missing {sorted(expected - actual)[:5]}, "
                         f"unexpected {sorted(actual - expected)[:5]}")


def check_inventory(dist, routes, baseline):
    if baseline - routes:
        raise ValueError(f"Previously published pages missing: {sorted(baseline - routes)}")
    files = {path.relative_to(dist).as_posix() for path in dist.rglob("*.html")
             if not path.is_relative_to(dist / "rustdoc") and path != dist / "404.html"}
    compare({path[1:] + "index.html" for path in routes}, files, "HTML inventory")


def locations(origin, path, root, child):
    tree = ElementTree.fromstring(fetch(origin, path))
    if tree.tag != NS + root or not len(tree):
        raise ValueError(f"Missing or empty {root} in {path}")
    for node in tree:
        loc = node.findall(NS + "loc")
        if node.tag != NS + child or len(loc) != 1 or not loc[0].text:
            raise ValueError(f"Malformed {child} in {path}")
        yield loc[0].text


def check_sitemap(origin, routes):
    robots = fetch(origin, "/robots.txt").decode("utf-8")
    directives = [s for line in robots.splitlines() if (s := line.split("#")[0].strip())]
    if directives != ["User-agent: *", "Allow: /", f"Sitemap: {ORIGIN}{INDEX}"]:
        raise ValueError("robots.txt must allow the public site and point to the sitemap index")
    children = unique(locations(origin, INDEX, "sitemapindex", "sitemap"), "sitemap files")
    urls = []
    for url in children:
        if not re.fullmatch(re.escape(ORIGIN) + r"/[\w-]+\.xml", url):
            raise ValueError(f"Unexpected sitemap address {url}")
        urls.extend(locations(origin, url[len(ORIGIN):], "urlset", "url"))
    compare({ORIGIN + path for path in routes}, unique(urls, "sitemap entries"), "sitemap")


class Page(HTMLParser):
    """Collect metadata from the head only. Code examples may mention the same tags."""

    def __init__(self):
        super().__init__()
        self.head = False
        self.text = None
        self.fields = defaultdict(list)
        self.structured = []
        self.trail = False
        self.crumbs = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "head":
            self.head = True
        if tag == "nav":
            self.trail = attr.get("aria-label") == "Breadcrumb"
        if self.trail and tag == "a":
            self.crumbs.append(attr.get("href"))
        if self.trail and attr.get("aria-current") == "page":
            self.crumbs.append(None)
        if self.head and tag == "meta":
            key = (attr.get("name") or attr.get("property") or "").lower()
            value = attr.get("content") or ""
            if key in ("robots", "googlebot", "bingbot") and re.search(r"\b(noindex|none)\b", value, re.I):
                raise ValueError(f"Indexing blocked for {key}")
            if attr.get("http-equiv", "").lower() == "refresh":
                raise ValueError("Meta refresh on a canonical page")
            self.fields[key].append(value)
        if self.head and tag == "link" and "canonical" in attr.get("rel", "").lower().split():
            self.fields["canonical"].append(attr.get("href", ""))
        if tag == "h1" or (self.head and tag == "title"):
            self.text = tag
            self.fields[tag].append("")
        if self.head and tag == "script" and attr.get("type") == "application/ld+json":
            self.text = tag
            self.fields[tag].append("")

    def handle_data(self, data):
        if self.text:
            self.fields[self.text][-1] += data

    def handle_endtag(self, tag):
        if tag == "nav":
            self.trail = False
        if tag == "head":
            self.head = False
        if self.text == tag:
            self.text = None
            if tag == "script":
                value = json.loads(self.fields[tag][-1])
                rows = value if isinstance(value, list) else value.get("@graph", [value])
                self.structured.extend(rows)

    def one(self, key):
        values = self.fields[key]
        if len(values) != 1 or not values[0].strip():
            raise ValueError(f"Expected one nonempty {key}")
        return " ".join(values[0].split())


def breadcrumbs(page, route, routes):
    trails = [item for item in page.structured if item.get("@type") == "BreadcrumbList"]
    if route == "/" and not trails:
        return
    if len(trails) != 1:
        raise ValueError("Expected one BreadcrumbList")
    crumbs = trails[0].get("itemListElement", [])
    if len(crumbs) < 2:
        raise ValueError("Missing breadcrumb levels")
    if len(page.crumbs) != len(crumbs) or page.crumbs[-1] is not None:
        raise ValueError("Missing visible breadcrumb levels")
    for i, crumb in enumerate(crumbs, 1):
        if (crumb.get("@type") != "ListItem" or crumb.get("position") != i
                or not crumb.get("name", "").strip()):
            raise ValueError(f"Invalid breadcrumb {i}")
        url = crumb.get("item")
        if isinstance(url, dict):
            url = url.get("@id")
        if i == len(crumbs) and url is None:
            continue
        if (not url or not url.startswith(ORIGIN + "/") or url[len(ORIGIN):] not in routes
                or (i != len(crumbs) and page.crumbs[i - 1] != url[len(ORIGIN):])
                or (i == len(crumbs) and url != ORIGIN + route)):
            raise ValueError(f"Invalid breadcrumb destination {url}")


def inspect_page(route, html, routes):
    page = Page()
    page.feed(html)
    page.close()
    for key in ("canonical", "og:url"):
        if page.one(key) != ORIGIN + route:
            raise ValueError(f"Wrong {key} for {route}")
    title, heading = page.one("title"), page.one("h1")
    if any(re.match(r"^(404\b|page not found\b)", text, re.I) for text in (title, heading)):
        raise ValueError("Soft 404")
    description = page.one("description")
    language, _, topic = route.strip("/").partition("/")
    if topic and language in LANGUAGES:
        # A C++ guide may refer to the underlying C interface as well.
        for text in (heading, description):
            if not re.search(LANGUAGES[language], text):
                raise ValueError(f"Missing {language} binding in {text!r}")
    if page.one("og:description") != description:
        raise ValueError("Open Graph and search descriptions disagree")
    name = page.one("og:title")
    kind = "SoftwareSourceCode" if route == "/" else "TechArticle"
    records = [row for row in page.structured if row.get("@type") == kind]
    if len(records) != 1 or records[0].get("url") != ORIGIN + route:
        raise ValueError(f"Expected one {kind} record with the canonical URL")
    record = records[0]
    if record.get("description") != description or (route != "/" and record.get("headline") != name):
        raise ValueError(f"{kind} and Open Graph metadata disagree")
    image = page.one("og:image")
    if not image.startswith(ORIGIN + "/") or ".." in image or urlsplit(image).fragment:
        raise ValueError(f"Expected a site image, got {image}")
    if page.one("twitter:image") != image:
        raise ValueError("Social preview images disagree")
    breadcrumbs(page, route, routes)
    return title, description, image[len(ORIGIN):], page.one("tc-revision")


def verify(origin, routes, revision=None):
    if "/" not in routes or any(not re.fullmatch(r"/(?:[a-z0-9-]+/)*", p) for p in routes):
        raise ValueError("Expected site-relative routes including / and trailing slashes")
    check_sitemap(origin, routes)
    fetch(origin, "/missing-page-for-verification/", status=404)
    for root in RUSTDOC:
        html = fetch(origin, root, mime="text/html").decode("utf-8")
        if f'data-current-crate="{root.split("/")[-2]}"' not in html:
            raise ValueError(f"{root} does not identify its crate")

    def inspect(path):
        html = fetch(origin, path, mime="text/html").decode("utf-8")
        try:
            return inspect_page(path, html, routes)
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc

    # Check the home page first to avoid crawling a previous release during propagation.
    home = inspect("/")
    revision = revision or home[3]
    if revision != home[3]:
        raise ValueError(f"Expected revision {revision}, got {home[3]}")
    with ThreadPoolExecutor(max_workers=6) as pool:
        pages = {"/": home}
        paths = sorted(routes - {"/"})
        pages.update(zip(paths, pool.map(inspect, paths)))
    for path, (_, _, _, value) in pages.items():
        if value != revision:
            raise ValueError(f"{path}: expected revision {revision}, got {value}")
    titles, descriptions, images, _ = zip(*pages.values())
    unique(titles, "page titles")
    unique(descriptions, "page descriptions")
    for image in set(images):
        fetch(origin, image, mime="image/")
    return {"routes": sorted(routes), "revision": revision}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="compare production to site-report.json")
    args = parser.parse_args()
    if args.live:
        report = json.loads(REPORT.read_text())
        routes = unique(report["routes"], "expected pages")
        for delay in (0, 5, 10, 20, 40, 60):
            time.sleep(delay)
            try:
                verify(ORIGIN, routes, report["revision"])
                break
            except (ValueError, OSError, HTTPException, ElementTree.ParseError) as exc:
                if delay == 60:
                    raise
                print(f"Waiting for GitHub Pages: {exc}", flush=True)
    else:
        dist = Path("dist")
        routes = unique(json.loads(Path("routes.json").read_text()), "generated routes")
        baseline = unique(json.loads(Path("baseline.json").read_text()), "baseline")
        check_inventory(dist, routes, baseline)
        with serve(dist) as origin:
            report = verify(origin, routes)
        REPORT.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Checked {len(routes)} pages, the sitemap and both Rustdoc roots at {report['revision']}")


if __name__ == "__main__":
    main()
