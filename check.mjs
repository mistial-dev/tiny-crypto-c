// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import {readdirSync} from "node:fs";
import {join, resolve, sep} from "node:path";
import {chromium} from "playwright-core";

const root = resolve("dist");
const origin = "https://tiny-crypto.mistial.dev";
const browser = await chromium.launch({channel: "chrome"});
try {
  for (const width of [1440, 375]) {
    const page = await browser.newPage({viewport: {width, height: 860}, reducedMotion: "reduce"});
    page.setDefaultTimeout(7500);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.route("**/*", route => {
      const url = new URL(route.request().url());
      const path = join(root, decodeURIComponent(url.pathname), url.pathname.endsWith("/") ? "index.html" : "");
      if (url.origin !== origin || !path.startsWith(root + sep)) return route.abort();
      return route.fulfill({path}).catch(() => route.fulfill({status: 404, body: ""}));
    });
    const fits = async () => assert.ok(
      await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
      `Horizontal overflow at ${width}px on ${page.url()}`
    );
    const go = async path => {
      const response = await page.goto(origin + path);
      assert.equal(response.status(), 200, path);
      await fits();
    };

    const languages = ["c", "cpp", "rust", "python", "dotnet"];
    await go("/");
    const topics = new Set(languages.flatMap(language =>
      readdirSync(join(root, language), {withFileTypes: true})
        .filter(entry => entry.isDirectory()).map(entry => entry.name)
    ));
    for (const topic of ["aes", "des", "x509-checks"]) assert.ok(topics.has(topic), topic);
    for (const language of languages) {
      for (const topic of topics) {
        const link = page.locator(`main a[href="/${language}/${topic}/"]`).first();
        assert.ok(await link.isVisible(), `Missing homepage guide for ${language}/${topic}`);
      }
    }

    for (const guide of ["standards", "embedded-cryptography", "smart-cards", "pki"]) {
      await go(`/${guide}/`);
      for (const language of languages) {
        assert.ok(await page.locator(`main .sl-markdown-content a[href^="/${language}/"]`).count(),
                  `Missing ${language} examples in ${guide}`);
      }
    }

    for (const language of languages) {
      const path = `/${language}/an10922/`;
      await go(`/${language}/`);
      for (const slug of ["aes", "des", "mac", "aead", "hash", "stream", "pbkdf2", "kdf", "hkdf", "ec"]) {
        await page.locator(`main a[href="/${language}/${slug}/"]`).first().waitFor();
      }
      await page.locator(`main a[href="${path}"]`).first().click();
      await page.waitForURL(origin + path);
      assert.match(await page.locator("h1").innerText(), /AN10922/i);
      await page.locator("main pre:visible").filter({hasText: /diversif/i}).first().waitFor();
      await fits();
      for (const [slug, expected] of [
        ["twic", [/UUID/i, /FASC-N/i, /cancell?ed|cancellation/i, /barcode/i]],
        ["crc", [/340bc6d9/i, /cbf43926/i, /bf05/i, /906e/i]],
        ["scp", [/6e3e560916763faa/i, /query/, /9000/]],
        ["aes", [/CTR/i, /OFB/i, /CBC/i, /IV/, /decrypt/i, /16/]],
        ["des", [/CFB1/i, /CFB8/i, /CFB64/i, /ECB/, /CBC/, /decrypt/i, /legacy|existing/i]],
        ["aead", [/GCM/i, /aad_update|update_aad|AppendAssociatedData/, /CCM/i, /EAX/i, /prime/i, /SIV/i, /reject/i, /nonce/i]],
        ["mac", [/HMAC/i, /CMAC/i, /set_iv|SetIv|set_chaining_value/, /192/, /9797/, /KMAC/i, /reject/i, /32/]],
        ["hash", [/SHA.?1/i, /SHA.?224/i, /SHA.?256/i, /SHA.?384/i, /SHA.?512/i, /BLAKE2s/i, /BLAKE2b/i]],
        ["stream", [/ChaCha20/i, /Salsa20/i, /70/, /counter/i]],
        ["rsa", [/RSA-2048/i, /PSS/i, /65537|0x01, 0x00, 0x01|1, 0, 1/i, /salt/i, /both encodings match/, /public work units/]],
        ["ec", [/P-?256/i, /ECDSA/i, /signature/i, /point/i]],
        ["kdf", [/SSKDF/i, /KBKDF/i, /feedback/i, /pipeline/i, /counter/i]],
        ["hkdf", [/extract/i, /expand/i, /salt/i, /255/, /42/, /info/i]],
        ["pbkdf2", [/33/, /HMAC/, /budget/i, /salt/i]],
        ["aes-kw", [/KWP/, /KW/, /unwrap/i, /length/i]],
        ["operations", [/key/i, /message/i]],
        ["x509-checks", [/test\.org/i, /1830297600/, /UTC/i]],
        ["x509", [/issuer/i, /trust/i, /publish/i, /acquire/i, /revision/i]],
      ]) {
        await go(`/${language}/${slug}/`);
        const text = await page.locator("main").innerText();
        for (const pattern of expected) assert.match(text, pattern, page.url() + " " + pattern);
        assert.doesNotMatch(text, /Compare calls|Compare examples/);
        const nav = page.locator("main a");
        const related = {aes: ["aead", "aes-kw"], des: ["mac", "an10922"]};
        for (const topic of related[slug] ?? []) {
          assert.ok(await page.locator(`main a[href="/${language}/${topic}/"]`).count(), page.url());
        }
        for (const other of languages) {
          if (other !== language)
            assert.ok(await nav.evaluateAll((links, href) => links.some(a => a.pathname === href),
                                            `/${other}/${slug}/`));
        }
      }
    }

    await go("/");
    await page.getByRole("button", {name: "Search", exact: true}).click();
    await page.locator("site-search input").first().fill("AN10922");
    await page.locator('site-search a[href*="/an10922/"]').first().click();
    await page.waitForURL(/\/an10922\//);
    assert.match(await page.locator("h1").innerText(), /AN10922/i);
    await fits();
    assert.deepEqual(errors, []);
    await page.close();
    console.log("Verified at", width, "pixels");
  }
} finally {
  await browser.close();
}
