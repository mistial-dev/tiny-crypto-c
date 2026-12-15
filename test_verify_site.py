# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the publication checks without contacting GitHub Pages."""
from pathlib import Path
import json
import tempfile
import unittest

import verify_site as site


def page(route):
    title = "Tiny-Crypto in C" if route == "/" else "AES in C"
    crumbs = {"@context": "https://schema.org", "@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": 1, "name": "Home", "item": site.ORIGIN + "/"},
        {"@type": "ListItem", "position": 2, "name": title, "item": site.ORIGIN + route},
    ]}
    schema = {"@context": "https://schema.org", "url": site.ORIGIN + route,
              "description": f"Learn {title}"}
    if route == "/":
        schema.update({"@type": "SoftwareSourceCode", "name": title})
    else:
        schema.update({"@type": "TechArticle", "headline": title})
    trail = (f'<nav aria-label="Breadcrumb"><a href="/">Home</a>'
             f'<span aria-current="page">{title}</span></nav>' if route != "/" else "")
    return f"""<html><head><title>{title}</title><link rel="canonical" href="{site.ORIGIN}{route}">
        <meta name="tc-revision" content="revision1">
        <meta name="description" content="Learn {title}">
        <meta property="og:title" content="{title}">
        <meta property="og:description" content="Learn {title}">
        <meta property="og:url" content="{site.ORIGIN}{route}">
        <meta property="og:image" content="{site.ORIGIN}/cover.png">
        <meta name="twitter:image" content="{site.ORIGIN}/cover.png">
        <script type="application/ld+json">{json.dumps(schema)}</script>
        <script type="application/ld+json">{json.dumps(crumbs) if route != '/' else '{}'}</script>
        </head><body><h1>{title}</h1>{trail}</body></html>"""


def sitemap(root, child, paths):
    entries = "".join(f"<{child}><loc>{site.ORIGIN}{p}</loc></{child}>" for p in paths)
    return f'<{root} xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{entries}</{root}>'


class SiteTests(unittest.TestCase):
    routes = {"/", "/c/aes/"}

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dist = Path(temp.name)
        for route in self.routes:
            self.write(route + "index.html", page(route))
        for route in site.RUSTDOC:
            crate = route.split("/")[-2]
            self.write(route + "index.html", f'<meta name="rustdoc-vars" data-current-crate="{crate}">')
        self.write("/cover.png", "cover")
        self.write("/robots.txt", f"User-agent: *\nAllow: /\nSitemap: {site.ORIGIN}/sitemap-index.xml")
        self.write("/sitemap-index.xml", sitemap("sitemapindex", "sitemap", ["/one.xml", "/two.xml"]))
        self.write("/one.xml", sitemap("urlset", "url", ["/"]))
        self.write("/two.xml", sitemap("urlset", "url", ["/c/aes/"]))

    def write(self, route, text):
        path = self.dist / route.lstrip("/")
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(text, encoding="utf-8")

    def test_local_http_and_live_contract(self):
        with site.serve(self.dist) as origin:
            report = site.verify(origin, self.routes)
            self.assertEqual(report["revision"], "revision1")
            self.write("/c/aes/index.html", page("/c/aes/").replace("revision1", "old"))
            with self.assertRaisesRegex(ValueError, "revision"):
                site.verify(origin, self.routes, report["revision"])
            with self.assertRaisesRegex(ValueError, "301"):
                site.fetch(origin, "/c/aes")

    def test_routes_must_match_even_when_counts_do(self):
        with self.assertRaises(ValueError):
            site.check_inventory(self.dist, {"/", "/c/other/"}, self.routes)
        with self.assertRaises(ValueError):
            site.check_inventory(self.dist, {"/", "/c/other/"}, set())
        self.write("/unexpected.html", "orphan")
        with self.assertRaises(ValueError):
            site.check_inventory(self.dist, self.routes, self.routes)

    def test_robots_and_sitemap_index(self):
        with site.serve(self.dist) as origin:
            for paths in (["/one.xml", "/one.xml"], ["/one.xml?test"], []):
                with self.subTest(paths=paths), self.assertRaises(ValueError):
                    self.write("/sitemap-index.xml", sitemap("sitemapindex", "sitemap", paths))
                    site.check_sitemap(origin, self.routes)
            self.write("/robots.txt", "User-agent: *\nDisallow: /")
            with self.assertRaisesRegex(ValueError, "robots"):
                site.check_sitemap(origin, self.routes)

    def test_duplicate_descriptions(self):
        source = page("/c/aes/").replace("Learn AES in C", "Learn Tiny-Crypto in C")
        self.write("/c/aes/index.html", source)
        with site.serve(self.dist) as origin, self.assertRaisesRegex(ValueError, "descriptions"):
            site.verify(origin, self.routes)

    def test_sitemap_must_match_exactly(self):
        with site.serve(self.dist) as origin:
            for paths in (["/"], ["/other/"], ["/c/aes/?lang=c"], ["/c/aes/#more"],
                          ["/c/aes/", "/c/aes/"], ["/c/aes/", "/404/"]):
                with self.subTest(paths=paths), self.assertRaises(ValueError):
                    self.write("/two.xml", sitemap("urlset", "url", paths))
                    site.check_sitemap(origin, self.routes)

    def test_bad_page_metadata(self):
        source = page("/c/aes/")
        for before, after in (
            ("<head>", '<head><meta name="robots" content="noindex">'),
            ("<head>", '<head><meta http-equiv="refresh" content="0;url=/">'),
            ("<head>", '<head><meta name="description" content="Duplicate">'),
            ('rel="canonical"', 'rel="alternate"'),
            ('name="tc-revision"', 'name="revision"'),
            (site.ORIGIN + "/c/aes/", site.ORIGIN + "/c/other/"),
            (site.ORIGIN + "/cover.png", "/cover.png"),
            ("<h1>AES in C", "<h1>404"),
            ('"position": 2', '"position": 4'),
            ("BreadcrumbList", "WebPage"),
            ('aria-current="page"', 'aria-current="step"'),
            ("TechArticle", "WebPage"),
            ('"headline": "AES in C"', '"headline": "Unrelated"'),
            ('name="twitter:image"', 'name="image"'),
            ("Learn AES in C", "Learn AES in C++"),
            ("Learn AES in C", "Learn AES"),
        ):
            with self.subTest(before=before), self.assertRaises(ValueError):
                site.inspect_page("/c/aes/", source.replace(before, after), self.routes)
