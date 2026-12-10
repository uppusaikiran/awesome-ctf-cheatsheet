import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, extname, relative, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import GithubSlugger from 'github-slugger';
import MarkdownIt from 'markdown-it';

const root = fileURLToPath(new URL('../', import.meta.url));
const markdown = new MarkdownIt();
const paths = ['README.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md'];

for (const folder of ['guides', 'practice', 'templates']) {
  const entries = readdirSync(resolve(root, folder), { recursive: true, withFileTypes: true });
  for (const entry of entries) {
    if (entry.isFile() && extname(entry.name) === '.md') {
      paths.push(relative(root, resolve(entry.parentPath, entry.name)));
    }
  }
}

function headings(tokens) {
  const slugger = new GithubSlugger();
  return new Set(tokens.flatMap((token, index) => {
    if (token.type !== 'heading_open') return [];
    const text = tokens[index + 1].children
      .filter((child) => child.type !== 'html_inline')
      .map((child) => child.content)
      .join('');
    return [slugger.slug(text)];
  }));
}

test('Markdown links point to existing paths and headings', () => {
  const pages = new Map(paths.map((path) => {
    const file = resolve(root, path);
    return [file, markdown.parse(readFileSync(file, 'utf8'), {})];
  }));
  const failures = [];

  for (const [file, tokens] of pages) {
    for (const token of tokens) {
      for (const child of token.children ?? []) {
        const href = child.attrGet(child.type === 'image' ? 'src' : 'href');
        if (!href || /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(href)) continue;

        const url = new URL(href, pathToFileURL(file));
        const target = fileURLToPath(url);
        const location = token.map
          ? `${relative(root, file)}:${token.map[0] + 1}`
          : relative(root, file);
        const status = statSync(target, { throwIfNoEntry: false });

        if (!status) {
          failures.push(`${location} missing target: ${href}`);
        } else if (url.hash && status.isFile() && extname(target).toLowerCase() === '.md') {
          const targetTokens = pages.get(target) ?? markdown.parse(readFileSync(target, 'utf8'), {});
          if (!headings(targetTokens).has(decodeURIComponent(url.hash.slice(1)))) {
            failures.push(`${location} missing heading: ${href}`);
          }
        }
      }
    }
  }

  assert.deepEqual(failures, []);
});
