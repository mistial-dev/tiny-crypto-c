// SPDX-License-Identifier: GPL-2.0-or-later
import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import codeblocks from 'starlight-codeblocks';

const sidebar = JSON.parse(readFileSync(new URL('./navigation.json', import.meta.url)));
export default defineConfig({
  site: 'https://tiny-crypto.mistial.dev',
  trailingSlash: 'always',
  integrations: [
    starlight({
      title: 'Tiny-Crypto',
      description: 'Cryptography and smart card protocols for C, C++, Rust, Python and .NET.',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/mistial-dev/tiny-crypto-c' }],
      sidebar,
      customCss: ['./src/theme.css'],
      plugins: [codeblocks({ apiLinks: false })],
    }),
  ],
});
