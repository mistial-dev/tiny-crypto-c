// SPDX-FileCopyrightText: Mistial Dev
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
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

    await go("/an10922/");
    for (const [name, call] of [[/^C$/, "TC_AN10922_diversify"], [/^C\+\+$/, "tiny_crypto::an10922_diversify"],
                                [/^Rust$/, "Aes128::diversify_into"], [/^(\.NET|C#)$/, "An10922.Diversify"],
                                [/^Python$/, "crypto.an10922_diversify_into"]]) {
      await page.getByRole("tab", {name}).click();
      await page.locator("main pre:visible").filter({hasText: call}).first().waitFor();
      await fits();
    }
    await go("/crc/");
    await page.getByRole("tab", {name: "Python", selected: true}).waitFor();
    await page.locator("main pre:visible").filter({hasText: "crypto.crc32_update"}).first().waitFor();

    for (const language of ["c", "cpp", "rust", "python", "dotnet"]) {
      const path = `/${language}/an10922/`;
      await go(`/${language}/`);
      await page.locator(`main a[href="${path}"]`).first().click();
      await page.waitForURL(origin + path);
      assert.match(await page.locator("h1").innerText(), /AN10922/i);
      await page.locator("main pre:visible").filter({hasText: /diversif/i}).first().waitFor();
      await fits();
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
